package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDirKeys(t *testing.T) {
	dir := t.TempDir()
	pub := base64.StdEncoding.EncodeToString(testKey().Public().(ed25519.PublicKey))
	os.WriteFile(filepath.Join(dir, "SAT-01.pub"), []byte(pub+"\n"), 0o644)
	reg, err := DirKeys(dir)(context.Background())
	if err != nil || len(reg) != 1 || reg["SAT-01"] == nil {
		t.Fatalf("reg=%v err=%v", reg, err)
	}
	os.WriteFile(filepath.Join(dir, "SAT-02.pub"), []byte("short"), 0o644)
	if _, err := DirKeys(dir)(context.Background()); err == nil {
		t.Fatal("bad key accepted")
	}
}

func TestVaultKeys(t *testing.T) {
	pub := base64.StdEncoding.EncodeToString(testKey().Public().(ed25519.PublicKey))
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "good" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path != "/v1/secret/data/ground/edge-keys" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte(`{"data":{"data":{"SAT-01":"` + pub + `"},"metadata":{"version":3}}}`))
	}))
	defer vault.Close()

	reg, err := VaultKeys(vault.URL, "good", "secret/data/ground/edge-keys")(context.Background())
	if err != nil || len(reg) != 1 || reg["SAT-01"] == nil {
		t.Fatalf("reg=%v err=%v", reg, err)
	}
	if _, err := VaultKeys(vault.URL, "bad", "secret/data/ground/edge-keys")(context.Background()); err == nil {
		t.Fatal("bad token accepted")
	}
}
