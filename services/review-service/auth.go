package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

type ctxKey struct{}

// Auth checks the Keycloak access token on every request and requires the
// operator realm role.
type Auth struct {
	verifier *oidc.IDTokenVerifier
	role     string
}

// The keys are fetched from jwksURL, which may differ from the issuer when the
// service reaches Keycloak by an internal name.
func NewAuth(ctx context.Context, issuer, jwksURL, audience, role string) *Auth {
	keys := oidc.NewRemoteKeySet(ctx, jwksURL)
	return &Auth{verifier: oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: audience}), role: role}
}

type claims struct {
	Username    string `json:"preferred_username"`
	RealmAccess struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

func (a *Auth) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			http.Error(w, "bearer token required", http.StatusUnauthorized)
			return
		}
		tok, err := a.verifier.Verify(r.Context(), raw)
		if err != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		var c claims
		if err := tok.Claims(&c); err != nil || c.Username == "" {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		if !slices.Contains(c.RealmAccess.Roles, a.role) {
			http.Error(w, "operator role required", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c.Username)))
	})
}

func operator(r *http.Request) (string, error) {
	if name, ok := r.Context().Value(ctxKey{}).(string); ok && name != "" {
		return name, nil
	}
	return "", errors.New("not logged in")
}
