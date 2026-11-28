package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	framesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "downlink_frames_total",
		Help: "Downlink requests by result.",
	}, []string{"sat_id", "result"})
	ingestSeconds = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "downlink_ingest_seconds",
		Help:    "Time from request start to event published.",
		Buckets: prometheus.ExponentialBuckets(0.001, 2, 14),
	})
	imageBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "downlink_bytes_total",
		Help: "Image bytes received, compressed (wire) and raw.",
	}, []string{"kind"})
)

type Config struct {
	Addr, MetricsAddr         string
	CertFile, KeyFile, CAFile string
	KeysDir, ObjectDir        string
	VaultAddr, VaultToken     string
	VaultKeysPath             string
	KeysRefresh               time.Duration
	Brokers, Topic            string
	DatabaseURL               string
	MaxImageBytes             int64
}

func configFromEnv() Config {
	max, _ := strconv.ParseInt(env("MAX_IMAGE_BYTES", "67108864"), 10, 64)
	refresh, err := time.ParseDuration(env("KEYS_REFRESH", "1m"))
	if err != nil || refresh <= 0 {
		refresh = time.Minute
	}
	return Config{
		Addr:          env("LISTEN_ADDR", ":8443"),
		MetricsAddr:   env("METRICS_ADDR", ":9102"),
		CertFile:      env("TLS_CERT", "certs/ground-ingester.crt"),
		KeyFile:       env("TLS_KEY", "certs/ground-ingester.key"),
		CAFile:        env("TLS_CA", "certs/ca.crt"),
		KeysDir:       env("EDGE_KEYS_DIR", "keys"),
		VaultAddr:     os.Getenv("VAULT_ADDR"),
		VaultToken:    os.Getenv("VAULT_TOKEN"),
		VaultKeysPath: env("VAULT_KEYS_PATH", "secret/data/ground/edge-keys"),
		KeysRefresh:   refresh,
		ObjectDir:     env("OBJECT_DIR", "data/objects"),
		Brokers:       os.Getenv("KAFKA_BROKERS"),
		DatabaseURL:   os.Getenv("DATABASE_URL"),
		Topic:         env("KAFKA_TOPIC", "eo.downlink.v1"),
		MaxImageBytes: max,
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type Server struct {
	cfg    Config
	keys   *Keys
	replay Replay
	pub    Publisher
	log    *slog.Logger
}

func (s *Server) handleDownlink(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	satID := r.Header.Get("X-Sat-Id")
	ev, err := s.ingest(r)
	result := "accepted"
	switch {
	case errors.Is(err, ErrDuplicate):
		result = "duplicate"
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, `{"status":"duplicate"}`)
	case err != nil:
		status := http.StatusInternalServerError
		var rej *Rejection
		if errors.As(err, &rej) {
			status = rej.Status
		}
		result = strconv.Itoa(status)
		s.log.Warn("rejected", "sat_id", satID, "status", status, "reason", err.Error())
		http.Error(w, err.Error(), status)
	default:
		ingestSeconds.Observe(time.Since(start).Seconds())
		s.log.Info("accepted", "sat_id", ev.SatID, "seq", ev.Seq, "sha256", ev.SHA256[:12], "bytes", ev.Bytes)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"status":"accepted","sha256":%q}`+"\n", ev.SHA256)
	}
	if satIDRe.MatchString(satID) {
		framesTotal.WithLabelValues(satID, result).Inc()
	}
}

func (s *Server) ingest(r *http.Request) (*DownlinkEvent, error) {
	if r.Method != http.MethodPost {
		return nil, reject(http.StatusMethodNotAllowed, "POST only")
	}
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, reject(http.StatusUnauthorized, "client certificate required")
	}
	f, err := ParseFrame(r.Header)
	if err != nil {
		return nil, err
	}
	cn := r.TLS.PeerCertificates[0].Subject.CommonName
	if cn != f.SatID {
		return nil, reject(http.StatusForbidden, "certificate CN %q may not send as %s", cn, f.SatID)
	}
	if err := s.keys.VerifySignature(f); err != nil {
		return nil, err
	}
	if err := s.replay.Check(r.Context(), f); err != nil {
		return nil, err
	}

	counted := &countingReader{r: http.MaxBytesReader(nil, r.Body, s.cfg.MaxImageBytes)}
	image, err := Decompress(counted, s.cfg.MaxImageBytes)
	if err != nil {
		return nil, err
	}
	if err := CheckIntegrity(f, image); err != nil {
		return nil, err
	}

	path := filepath.Join(s.cfg.ObjectDir, f.SHA256)
	if err := writeFileAtomic(path, image); err != nil {
		return nil, err
	}
	if err := s.replay.Commit(r.Context(), f); err != nil {
		return nil, err
	}

	ev := &DownlinkEvent{
		SatID:           f.SatID,
		Seq:             f.Seq,
		CaptureTsMs:     f.CaptureTsMs,
		ReceivedTsMs:    time.Now().UnixMilli(),
		SHA256:          f.SHA256,
		Bytes:           len(image),
		CompressedBytes: counted.n,
		ObjectURI:       "file://" + path,
		ClientCertCN:    cn,
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.pub.Publish(ctx, ev); err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	imageBytes.WithLabelValues("compressed").Add(float64(counted.n))
	imageBytes.WithLabelValues("raw").Add(float64(len(image)))
	return ev, nil
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

type countingReader struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func tlsConfig(cfg Config) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no certificates in %s", cfg.CAFile)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("exit", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg := configFromEnv()
	src, from := DirKeys(cfg.KeysDir), cfg.KeysDir
	if cfg.VaultAddr != "" {
		src, from = VaultKeys(cfg.VaultAddr, cfg.VaultToken, cfg.VaultKeysPath), cfg.VaultAddr
	}
	reg, err := src(context.Background())
	if err != nil {
		return fmt.Errorf("keys from %s: %w", from, err)
	}
	if len(reg) == 0 {
		log.Warn("no satellite keys yet, every downlink will be refused until they are added", "from", from)
	}
	keys := NewKeys(reg)
	tc, err := tlsConfig(cfg)
	if err != nil {
		return err
	}
	pub, err := NewPublisher(cfg.Brokers, cfg.Topic)
	if err != nil {
		return err
	}
	defer pub.Close()

	var replay Replay = NewReplayGuard()
	if cfg.DatabaseURL != "" {
		pg, err := NewPGReplay(context.Background(), cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer pg.Close()
		replay = pg
	} else {
		log.Warn("DATABASE_URL not set, replay state is kept in memory only")
	}

	s := &Server{cfg: cfg, keys: keys, replay: replay, pub: pub, log: log}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/downlink", s.handleDownlink)
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		TLSConfig:         tc,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
	}

	ops := http.NewServeMux()
	ops.Handle("/metrics", promhttp.Handler())
	ops.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	opsSrv := &http.Server{Addr: cfg.MetricsAddr, Handler: ops, ReadHeaderTimeout: 5 * time.Second}

	errc := make(chan error, 2)
	go func() { errc <- srv.ListenAndServeTLS("", "") }()
	go func() { errc <- opsSrv.ListenAndServe() }()
	log.Info("listening", "addr", cfg.Addr, "metrics", cfg.MetricsAddr, "satellites", keys.Len(), "keys_from", from, "kafka", cfg.Brokers != "", "postgres", cfg.DatabaseURL != "")

	refreshCtx, stopRefresh := context.WithCancel(context.Background())
	defer stopRefresh()
	go keys.Refresh(refreshCtx, src, cfg.KeysRefresh, log)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errc:
		return err
	case <-stop:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = opsSrv.Shutdown(ctx)
	return srv.Shutdown(ctx)
}
