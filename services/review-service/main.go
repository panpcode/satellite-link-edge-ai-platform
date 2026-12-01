package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/twmb/franz-go/pkg/kgo"
)

var (
	eventsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "review_detection_events_total",
		Help: "Detection events read, by outcome.",
	}, []string{"outcome"})
	decisionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "review_decisions_total",
		Help: "Operator decisions.",
	}, []string{"decision"})
	alertsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "review_alerts_sent_total",
		Help: "Alerts published after approval.",
	})
	reportsGauge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "review_reports",
		Help: "Reports in the database by status.",
	}, []string{"status"})
)

type Config struct {
	Addr, MetricsAddr string
	DatabaseURL       string
	Brokers           string
	InTopic, OutTopic string
	Rule              Rule
	Issuer, JWKSURL   string
	Audience, Role    string
	UIClientID        string
	ObjectDir         string
}

func configFromEnv() Config {
	minConf, _ := strconv.ParseFloat(env("MIN_CONFIDENCE", "0.5"), 64)
	return Config{
		Addr:        env("LISTEN_ADDR", ":8090"),
		MetricsAddr: env("METRICS_ADDR", ":9104"),
		DatabaseURL: env("DATABASE_URL", "postgres://ground:ground@localhost:5432/ground"),
		Brokers:     env("KAFKA_BROKERS", "localhost:19092"),
		InTopic:     env("IN_TOPIC", "eo.detections.v1"),
		OutTopic:    env("OUT_TOPIC", "eo.alerts.v1"),
		Rule:        ParseRule(env("WATCH_LABELS", "airplane,boat,truck,bus"), minConf),
		Issuer:      env("OIDC_ISSUER", "http://localhost:8081/realms/ground"),
		JWKSURL:     env("OIDC_JWKS_URL", "http://localhost:8081/realms/ground/protocol/openid-connect/certs"),
		Audience:    env("OIDC_AUDIENCE", "review-service"),
		Role:        env("OIDC_ROLE", "operator"),
		UIClientID:  env("OIDC_UI_CLIENT", "review-ui"),
		ObjectDir:   env("OBJECT_DIR", "data/objects"),
	}
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

type Server struct {
	store     *Store
	log       *slog.Logger
	kick      chan struct{} // wakes the alert sender after an approval
	objectDir string
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/reports", s.list)
	mux.HandleFunc("GET /v1/reports/{id}", s.get)
	mux.HandleFunc("GET /v1/reports/{id}/image", s.image)
	mux.HandleFunc("POST /v1/reports/{id}/decision", s.decide)
	return mux
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	if status != "" && status != StatusPending && status != StatusApproved && status != StatusRejected {
		http.Error(w, "unknown status", http.StatusBadRequest)
		return
	}
	reports, err := s.store.List(r.Context(), status, 100)
	s.reply(w, reports, err)
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	rep, err := s.store.Get(r.Context(), id)
	s.reply(w, rep, err)
}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// image serves the photo a report is about. The file name comes from the
// database, never from the request, and must be a plain hash.
func (s *Server) image(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	rep, err := s.store.Get(r.Context(), id)
	if err != nil {
		s.reply(w, nil, err)
		return
	}
	if !sha256Re.MatchString(rep.SHA256) {
		http.Error(w, "no image for this report", http.StatusNotFound)
		return
	}
	data, err := os.ReadFile(filepath.Join(s.objectDir, rep.SHA256))
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "image not in the object store", http.StatusNotFound)
		return
	}
	if err != nil {
		s.reply(w, nil, err)
		return
	}
	ctype := http.DetectContentType(data)
	if !strings.HasPrefix(ctype, "image/") {
		ctype = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Write(data)
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	actor, err := operator(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	var body struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	status := map[string]string{"approve": StatusApproved, "reject": StatusRejected}[body.Decision]
	if status == "" {
		http.Error(w, `decision must be "approve" or "reject"`, http.StatusBadRequest)
		return
	}
	if err := s.store.Decide(r.Context(), id, status, actor, body.Note); err != nil {
		s.reply(w, nil, err)
		return
	}
	decisionsTotal.WithLabelValues(body.Decision).Inc()
	s.log.Info("decided", "report", id, "status", status, "by", actor)
	if status == StatusApproved {
		select {
		case s.kick <- struct{}{}:
		default:
		}
	}
	rep, err := s.store.Get(r.Context(), id)
	s.reply(w, rep, err)
}

func (s *Server) reply(w http.ResponseWriter, v any, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, ErrNotPending):
		http.Error(w, err.Error(), http.StatusConflict)
	case err != nil:
		s.log.Error("request", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	default:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
}

// consume turns detection events into reports. Offsets are committed only
// after the report is stored; Create is idempotent, so redelivery is harmless.
func consume(ctx context.Context, cl *kgo.Client, store *Store, rule Rule, log *slog.Logger) error {
	for {
		fetches := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			return nil
		}
		fetches.EachError(func(t string, p int32, err error) { log.Warn("fetch", "topic", t, "partition", p, "err", err) })
		var failed error
		fetches.EachRecord(func(rec *kgo.Record) {
			if failed != nil {
				return
			}
			var ev DetectionEvent
			if err := json.Unmarshal(rec.Value, &ev); err != nil || ev.SHA256 == "" {
				eventsTotal.WithLabelValues("invalid").Inc()
				log.Warn("invalid event", "offset", rec.Offset, "err", err)
				return
			}
			hits := rule.Matches(&ev)
			if len(hits) == 0 {
				eventsTotal.WithLabelValues("ignored").Inc()
				return
			}
			id, err := store.Create(ctx, &ev, Summary(&ev, hits), hits, rule.Uncertain(&ev))
			if err != nil {
				failed = err
				return
			}
			if id == 0 {
				eventsTotal.WithLabelValues("duplicate").Inc()
				return
			}
			eventsTotal.WithLabelValues("report").Inc()
			log.Info("report created", "id", id, "sat_id", ev.SatID, "seq", ev.Seq)
		})
		if failed != nil {
			return failed
		}
		if err := cl.CommitUncommittedOffsets(ctx); err != nil && ctx.Err() == nil {
			log.Warn("commit", "err", err)
		}
	}
}

type Alert struct {
	ReportID   int64           `json:"report_id"`
	SatID      string          `json:"sat_id"`
	Seq        int64           `json:"seq"`
	SHA256     string          `json:"sha256"`
	CapturedAt time.Time       `json:"captured_at"`
	Summary    string          `json:"summary"`
	Detections json.RawMessage `json:"detections"`
	ApprovedBy string          `json:"approved_by"`
	ApprovedAt time.Time       `json:"approved_at"`
	Note       *string         `json:"note,omitempty"`
}

// sendAlerts publishes approved reports. The approval is committed first and
// the alert is sent from here, so a broker outage delays alerts but loses none.
func sendAlerts(ctx context.Context, cl *kgo.Client, topic string, store *Store, kick <-chan struct{}, log *slog.Logger) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		if counts, err := store.CountByStatus(ctx); err == nil {
			for _, st := range []string{StatusPending, StatusApproved, StatusRejected} {
				reportsGauge.WithLabelValues(st).Set(float64(counts[st]))
			}
		}
		reports, err := store.UnsentAlerts(ctx)
		if err != nil && ctx.Err() == nil {
			log.Warn("unsent alerts", "err", err)
		}
		for _, r := range reports {
			b, _ := json.Marshal(Alert{
				ReportID: r.ID, SatID: r.SatID, Seq: r.Seq, SHA256: r.SHA256, CapturedAt: r.CapturedAt,
				Summary: r.Summary, Detections: r.Detections, ApprovedBy: *r.DecidedBy, ApprovedAt: *r.DecidedAt, Note: r.Note,
			})
			if err := cl.ProduceSync(ctx, &kgo.Record{Topic: topic, Key: []byte(r.SatID), Value: b}).FirstErr(); err != nil {
				log.Warn("alert not sent, will retry", "report", r.ID, "err", err)
				break
			}
			if err := store.MarkAlertSent(ctx, r.ID); err != nil {
				log.Warn("mark alert sent", "report", r.ID, "err", err)
				break
			}
			alertsTotal.Inc()
			log.Info("alert sent", "report", r.ID)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
	}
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
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := OpenStore(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("postgres: %w", err)
	}
	defer store.Close()

	cl, err := kgo.NewClient(
		kgo.SeedBrokers(strings.Split(cfg.Brokers, ",")...),
		kgo.ConsumerGroup("review-service"),
		kgo.ConsumeTopics(cfg.InTopic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.DisableAutoCommit(),
		kgo.RequiredAcks(kgo.AllISRAcks()),
	)
	if err != nil {
		return err
	}
	defer cl.Close()

	for _, d := range []string{"approve", "reject"} {
		decisionsTotal.WithLabelValues(d)
	}
	s := &Server{store: store, log: log, kick: make(chan struct{}, 1), objectDir: cfg.ObjectDir}
	auth := NewAuth(ctx, cfg.Issuer, cfg.JWKSURL, cfg.Audience, cfg.Role)
	ui, err := UI(cfg.Issuer, cfg.UIClientID)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/", auth.Wrap(s.routes()))
	mux.Handle("/", ui)
	srv := &http.Server{Addr: cfg.Addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ops := http.NewServeMux()
	ops.Handle("/metrics", promhttp.Handler())
	ops.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	opsSrv := &http.Server{Addr: cfg.MetricsAddr, Handler: ops, ReadHeaderTimeout: 5 * time.Second}

	errc := make(chan error, 3)
	go func() { errc <- srv.ListenAndServe() }()
	go func() { errc <- opsSrv.ListenAndServe() }()
	go func() { errc <- consume(ctx, cl, store, cfg.Rule, log) }()
	go sendAlerts(ctx, cl, cfg.OutTopic, store, s.kick, log)
	log.Info("listening", "addr", cfg.Addr, "metrics", cfg.MetricsAddr, "issuer", cfg.Issuer, "watch", cfg.Rule.Watch, "min_confidence", cfg.Rule.MinConfidence)

	select {
	case err := <-errc:
		if err != nil {
			return err
		}
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = opsSrv.Shutdown(shut)
	return srv.Shutdown(shut)
}
