package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Needs Postgres: TEST_DATABASE_URL=postgres://ground:ground@localhost:5432/ground
func testStore(t *testing.T) *Store {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	s, err := OpenStore(context.Background(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestReviewFlow(t *testing.T) {
	store := testStore(t)
	ctx := context.Background()
	ev := testEvent()
	png := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 32)...)
	png = append(png, strconv.FormatInt(time.Now().UnixNano(), 10)...)
	sum := sha256.Sum256(png)
	ev.SHA256 = hex.EncodeToString(sum[:])
	ev.SatID, ev.Seq = "SAT-TEST", uint64(time.Now().UnixNano())
	objects := t.TempDir()
	rule := ParseRule("truck,boat", 0.5)
	hits, uncertain := rule.Matches(ev), rule.Uncertain(ev)

	id, err := store.Create(ctx, ev, Summary(ev, hits), hits, uncertain)
	if err != nil || id == 0 {
		t.Fatalf("create: id=%d err=%v", id, err)
	}
	t.Cleanup(func() {
		_, _ = store.db.Exec(ctx, `DELETE FROM audit_log WHERE report_id = $1`, id)
		_, _ = store.db.Exec(ctx, `DELETE FROM reports WHERE id = $1`, id)
	})
	if again, err := store.Create(ctx, ev, "x", hits, nil); err != nil || again != 0 {
		t.Fatalf("redelivered event should be a no-op: id=%d err=%v", again, err)
	}
	next := *ev
	next.Seq++
	resent, err := store.Create(ctx, &next, "same picture, new frame", hits, nil)
	if err != nil || resent == 0 {
		t.Fatalf("same picture in a new frame should get its own report: id=%d err=%v", resent, err)
	}
	t.Cleanup(func() {
		_, _ = store.db.Exec(ctx, `DELETE FROM audit_log WHERE report_id = $1`, resent)
		_, _ = store.db.Exec(ctx, `DELETE FROM reports WHERE id = $1`, resent)
	})

	auth, sign := testAuth(t)
	s := &Server{store: store, log: slog.New(slog.NewTextHandler(io.Discard, nil)), kick: make(chan struct{}, 1), objectDir: objects}
	srv := httptest.NewServer(auth.Wrap(s.routes()))
	defer srv.Close()
	do := func(method, path, user, body string) *http.Response {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if user != "" {
			req.Header.Set("Authorization", "Bearer "+sign(tokenOpts{user: user, roles: []string{"operator"}}))
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	decide := func(operator, body string) int {
		res := do(http.MethodPost, "/v1/reports/"+strconv.FormatInt(id, 10)+"/decision", operator, body)
		res.Body.Close()
		return res.StatusCode
	}

	for _, c := range []struct {
		name, operator, body string
		want                 int
	}{
		{"no operator", "", `{"decision":"approve"}`, http.StatusUnauthorized},
		{"bad decision", "alice", `{"decision":"maybe"}`, http.StatusBadRequest},
		{"approve", "alice", `{"decision":"approve","note":"confirmed with second pass"}`, http.StatusOK},
		{"decided twice", "bob", `{"decision":"reject"}`, http.StatusConflict},
	} {
		if got := decide(c.operator, c.body); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}

	res := do(http.MethodGet, "/v1/reports/"+strconv.FormatInt(id, 10), "alice", "")
	defer res.Body.Close()
	var rep Report
	if err := json.NewDecoder(res.Body).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	if rep.Status != StatusApproved || rep.DecidedBy == nil || *rep.DecidedBy != "alice" {
		t.Fatalf("got status %s by %v", rep.Status, rep.DecidedBy)
	}
	if !strings.Contains(string(rep.Uncertain), `"confidence":0.3`) {
		t.Fatalf("uncertain = %s", rep.Uncertain)
	}
	var actions []string
	for _, a := range rep.Audit {
		actions = append(actions, a.Action+":"+a.Actor)
	}
	if strings.Join(actions, ",") != "created:review-service,approved:alice" {
		t.Fatalf("audit = %v", actions)
	}

	path := "/v1/reports/" + strconv.FormatInt(id, 10) + "/image"
	if res := do(http.MethodGet, path, "alice", ""); res.StatusCode != http.StatusNotFound {
		t.Fatalf("missing image: got %d, want 404", res.StatusCode)
	}
	if err := os.WriteFile(filepath.Join(objects, ev.SHA256), png, 0o644); err != nil {
		t.Fatal(err)
	}
	img := do(http.MethodGet, path, "alice", "")
	body, _ := io.ReadAll(img.Body)
	img.Body.Close()
	if img.StatusCode != http.StatusOK || img.Header.Get("Content-Type") != "image/png" || !bytes.Equal(body, png) {
		t.Fatalf("image: %d %s %d bytes", img.StatusCode, img.Header.Get("Content-Type"), len(body))
	}
	if res := do(http.MethodGet, path, "", ""); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("image without token: got %d", res.StatusCode)
	}

	unsent, err := store.UnsentAlerts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range unsent {
		if r.ID == id {
			found = true
			if err := store.MarkAlertSent(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !found {
		t.Fatal("approved report missing from unsent alerts")
	}
}
