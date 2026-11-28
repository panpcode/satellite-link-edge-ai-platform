package main

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
)

//go:embed ui
var uiFiles embed.FS

// UI serves the operator page. The page itself is public; everything it shows
// comes from /v1, which needs a token.
func UI(issuer, clientID string) (http.Handler, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	keycloak := u.Scheme + "://" + u.Host
	cfg, _ := json.Marshal(map[string]string{"issuer": issuer, "client_id": clientID})
	sub, err := fs.Sub(uiFiles, "ui")
	if err != nil {
		return nil, err
	}
	files := http.FileServerFS(sub)
	csp := "default-src 'self'; connect-src 'self' " + keycloak + "; img-src 'self' blob: data:; " +
		"style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		switch r.URL.Path {
		case "/config.json":
			h.Set("Content-Type", "application/json")
			w.Write(cfg)
		case "/", "/index.html", "/app.js", "/style.css":
			h.Set("Cache-Control", "no-cache")
			files.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}), nil
}
