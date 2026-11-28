package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUI(t *testing.T) {
	h, err := UI("http://localhost:8081/realms/ground", "review-ui")
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}

	w := get("/")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "/app.js") {
		t.Fatalf("index: %d", w.Code)
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self' http://localhost:8081") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("csp = %q", csp)
	}

	var cfg map[string]string
	if err := json.Unmarshal(get("/config.json").Body.Bytes(), &cfg); err != nil || cfg["client_id"] != "review-ui" {
		t.Fatalf("config = %v, %v", cfg, err)
	}
	for _, p := range []string{"/app.js", "/style.css"} {
		if c := get(p).Code; c != http.StatusOK {
			t.Errorf("%s: %d", p, c)
		}
	}
	if c := get("/ui_test.go").Code; c != http.StatusNotFound {
		t.Errorf("unknown path: %d", c)
	}
}
