package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// Same vector is checked in edge-satellite-tx/src/frame.rs
const (
	vecPub = "6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw="
	vecSig = "3+flVkZvO/aBOKyaSmZY3Ia5gLzC0TB55ZxhaK/Orib6iA25klFv6xPLpMcNRJdGOYwCbLkLJq5QcraZMX3zDA=="
	vecSHA = "aa03d210a8898fd28c8de96984f0bdf0c4dc7bc32e5db49769c65094c84c13e4"
)

func testKey() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)) }

func TestSharedVector(t *testing.T) {
	pub, _ := base64.StdEncoding.DecodeString(vecPub)
	sig, _ := base64.StdEncoding.DecodeString(vecSig)
	reg := KeyRegistry{"SAT-01": pub}
	f := &Frame{SatID: "SAT-01", Seq: 42, CaptureTsMs: 1764201600000, SHA256: vecSHA, Signature: sig}
	if err := reg.VerifySignature(f); err != nil {
		t.Fatal(err)
	}
	f.Seq = 43
	if err := reg.VerifySignature(f); err == nil {
		t.Fatal("changed seq still verifies")
	}
}

type req struct {
	satID, cn string
	seq       uint64
	image     []byte
	key       ed25519.PrivateKey
	tamper    bool
}

func (q req) build(t *testing.T) *http.Request {
	sum := sha256.Sum256(q.image)
	sha := hex.EncodeToString(sum[:])
	sig := ed25519.Sign(q.key, CanonicalMessage(q.satID, q.seq, 1764201600000, sha))
	payload := q.image
	if q.tamper {
		payload = append(bytes.Clone(q.image), 'x')
	}
	enc, _ := zstd.NewWriter(nil)
	body := enc.EncodeAll(payload, nil)
	r := httptest.NewRequest(http.MethodPost, "/v1/downlink", bytes.NewReader(body))
	r.Header.Set("X-Sat-Id", q.satID)
	r.Header.Set("X-Seq", strconv.FormatUint(q.seq, 10))
	r.Header.Set("X-Capture-Ts", "1764201600000")
	r.Header.Set("X-Payload-Sha256", sha)
	r.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(sig))
	r.Header.Set("Content-Encoding", "zstd")
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Subject: pkix.Name{CommonName: q.cn}}}}
	return r
}

type memPublisher struct{ events []*DownlinkEvent }

func (m *memPublisher) Publish(_ context.Context, ev *DownlinkEvent) error {
	m.events = append(m.events, ev)
	return nil
}
func (m *memPublisher) Close() {}

func newTestServer(t *testing.T, replay Replay) (*Server, *memPublisher) {
	pub := &memPublisher{}
	return &Server{
		cfg:    Config{ObjectDir: t.TempDir(), MaxImageBytes: 1 << 20},
		keys:   NewKeys(KeyRegistry{"SAT-01": testKey().Public().(ed25519.PublicKey)}),
		replay: replay,
		pub:    pub,
		log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, pub
}

func status(s *Server, r *http.Request) int {
	w := httptest.NewRecorder()
	s.handleDownlink(w, r)
	return w.Code
}

func TestDownlink(t *testing.T) {
	img := []byte("not really a jpeg, but bytes are bytes")
	_, other, _ := ed25519.GenerateKey(nil)
	ok := req{satID: "SAT-01", cn: "SAT-01", seq: 10, image: img, key: testKey()}

	cases := []struct {
		name string
		q    req
		want int
	}{
		{"accepted", ok, http.StatusAccepted},
		{"resend is duplicate", ok, http.StatusOK},
		{"replay older seq", req{"SAT-01", "SAT-01", 9, []byte("old"), testKey(), false}, http.StatusConflict},
		{"cert for another satellite", req{"SAT-01", "SAT-02", 11, img, testKey(), false}, http.StatusForbidden},
		{"unknown satellite", req{"SAT-09", "SAT-09", 11, img, testKey(), false}, http.StatusForbidden},
		{"wrong signing key", req{"SAT-01", "SAT-01", 11, img, other, false}, http.StatusUnauthorized},
		{"payload changed after signing", req{"SAT-01", "SAT-01", 11, img, testKey(), true}, http.StatusUnprocessableEntity},
		{"next seq", req{"SAT-01", "SAT-01", 11, []byte("next"), testKey(), false}, http.StatusAccepted},
	}
	for name, replay := range replayStores(t) {
		t.Run(name, func(t *testing.T) {
			s, pub := newTestServer(t, replay)
			for _, c := range cases {
				if got := status(s, c.q.build(t)); got != c.want {
					t.Errorf("%s: got %d, want %d", c.name, got, c.want)
				}
			}
			if len(pub.events) != 2 {
				t.Fatalf("published %d events, want 2", len(pub.events))
			}
		})
	}
}

// Postgres runs only when TEST_DATABASE_URL is set, e.g. against the compose database.
func replayStores(t *testing.T) map[string]Replay {
	stores := map[string]Replay{"memory": NewReplayGuard()}
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		return stores
	}
	ctx := context.Background()
	pg, err := NewPGReplay(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	if _, err := pg.db.Exec(ctx, `DELETE FROM satellite_seq WHERE sat_id = 'SAT-01'`); err != nil {
		t.Fatal(err)
	}
	stores["postgres"] = pg
	return stores
}

func TestDecompressLimit(t *testing.T) {
	enc, _ := zstd.NewWriter(nil)
	bomb := enc.EncodeAll(make([]byte, 4<<20), nil)
	_, err := Decompress(bytes.NewReader(bomb), 1<<20)
	var rej *Rejection
	if !errors.As(err, &rej) || rej.Status != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %v, want 413 (compressed %d bytes)", err, len(bomb))
	}
}
