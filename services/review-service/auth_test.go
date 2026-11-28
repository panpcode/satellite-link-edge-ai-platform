package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
)

const testIssuer = "http://keycloak.test/realms/ground"

type tokenOpts struct {
	user     string
	roles    []string
	issuer   string
	audience string
	expires  time.Time
}

// testAuth returns an Auth that trusts a local RSA key, and a function that
// signs tokens with it the way Keycloak would.
func testAuth(t *testing.T) (*Auth, func(tokenOpts) string) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Public()}}
	auth := &Auth{verifier: oidc.NewVerifier(testIssuer, keys, &oidc.Config{ClientID: "review-service"}), role: "operator"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(o tokenOpts) string {
		if o.issuer == "" {
			o.issuer = testIssuer
		}
		if o.audience == "" {
			o.audience = "review-service"
		}
		if o.expires.IsZero() {
			o.expires = time.Now().Add(time.Minute)
		}
		payload, _ := json.Marshal(map[string]any{
			"iss": o.issuer, "aud": o.audience, "exp": o.expires.Unix(), "iat": time.Now().Unix(),
			"preferred_username": o.user, "realm_access": map[string]any{"roles": o.roles},
		})
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := jws.CompactSerialize()
		return s
	}
	return auth, sign
}

func TestAuth(t *testing.T) {
	auth, sign := testAuth(t)
	h := auth.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, _ := operator(r)
		w.Write([]byte(name))
	}))
	op := []string{"operator"}
	cases := []struct {
		name  string
		token string
		want  int
	}{
		{"no token", "", http.StatusUnauthorized},
		{"garbage", "abc.def.ghi", http.StatusUnauthorized},
		{"operator", sign(tokenOpts{user: "alice", roles: op}), http.StatusOK},
		{"no operator role", sign(tokenOpts{user: "bob"}), http.StatusForbidden},
		{"other issuer", sign(tokenOpts{user: "alice", roles: op, issuer: "http://evil.test/realms/ground"}), http.StatusUnauthorized},
		{"other audience", sign(tokenOpts{user: "alice", roles: op, audience: "account"}), http.StatusUnauthorized},
		{"expired", sign(tokenOpts{user: "alice", roles: op, expires: time.Now().Add(-time.Minute)}), http.StatusUnauthorized},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/v1/reports", nil)
		if c.token != "" {
			r.Header.Set("Authorization", "Bearer "+c.token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, w.Code, c.want)
		}
		if c.want == http.StatusOK && w.Body.String() != "alice" {
			t.Errorf("%s: operator = %q", c.name, w.Body.String())
		}
	}
}
