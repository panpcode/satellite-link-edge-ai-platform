package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// KeyRegistry maps a satellite id to its Ed25519 public key.
type KeyRegistry map[string]ed25519.PublicKey

func parseKeys(raw map[string]string) (KeyRegistry, error) {
	reg := KeyRegistry{}
	for sat, b64 := range raw {
		if !satIDRe.MatchString(sat) {
			return nil, fmt.Errorf("bad satellite id %q", sat)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s: not a base64 Ed25519 public key", sat)
		}
		reg[sat] = ed25519.PublicKey(key)
	}
	return reg, nil
}

type KeySource func(ctx context.Context) (KeyRegistry, error)

// DirKeys reads <dir>/<SAT-ID>.pub.
func DirKeys(dir string) KeySource {
	return func(context.Context) (KeyRegistry, error) {
		paths, err := filepath.Glob(filepath.Join(dir, "*.pub"))
		if err != nil {
			return nil, err
		}
		raw := map[string]string{}
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			raw[strings.TrimSuffix(filepath.Base(p), ".pub")] = string(b)
		}
		return parseKeys(raw)
	}
}

// VaultKeys reads a KV v2 secret whose fields are SAT-ID = base64 public key,
// e.g. path "secret/data/ground/edge-keys".
func VaultKeys(addr, token, path string) KeySource {
	client := &http.Client{Timeout: 5 * time.Second}
	url := strings.TrimRight(addr, "/") + "/v1/" + strings.TrimLeft(path, "/")
	return func(ctx context.Context) (KeyRegistry, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-Vault-Token", token)
		res, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("vault %s: HTTP %d", path, res.StatusCode)
		}
		var body struct {
			Data struct {
				Data map[string]string `json:"data"`
			} `json:"data"`
		}
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			return nil, fmt.Errorf("vault %s: %w", path, err)
		}
		return parseKeys(body.Data.Data)
	}
}

// Keys holds the current registry. It is swapped as a whole on refresh, so a
// request always sees one consistent set.
type Keys struct{ cur atomic.Pointer[KeyRegistry] }

func NewKeys(reg KeyRegistry) *Keys {
	k := &Keys{}
	k.cur.Store(&reg)
	return k
}

func (k *Keys) Len() int { return len(*k.cur.Load()) }

func (k *Keys) VerifySignature(f *Frame) error { return k.cur.Load().VerifySignature(f) }

// Refresh reloads the keys every interval. On error the old set stays, so a
// Vault outage does not lock out satellites that were already known.
func (k *Keys) Refresh(ctx context.Context, src KeySource, every time.Duration, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		reg, err := src(ctx)
		if err != nil {
			log.Warn("key refresh failed, keeping current keys", "err", err)
			continue
		}
		if len(reg) != k.Len() {
			log.Info("keys reloaded", "satellites", len(reg))
		}
		k.cur.Store(&reg)
	}
}
