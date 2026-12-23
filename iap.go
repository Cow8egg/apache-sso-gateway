package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const iapIssuer = "https://cloud.google.com/iap"
const keyURL = "https://www.gstatic.com/iap/verify/public_key"

type keyCache struct {
	mu    sync.Mutex
	keys  map[string]string
	until time.Time
}

// A missing kid fails closed until the next refresh. Rate-limit refresh on errors.
func (k *keyCache) load(ctx context.Context) map[string]string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if time.Now().Before(k.until) {
		return k.keys
	}
	k.keys = nil
	k.until = time.Now().Add(time.Second * 10)
	req, _ := http.NewRequestWithContext(ctx, "GET", keyURL, nil)
	client := http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 65537))
	var keys map[string]string
	if err != nil || len(b) > 65536 || json.Unmarshal(b, &keys) != nil {
		return nil
	}
	k.keys = keys
	k.until = time.Now().Add(5 * time.Minute)
	return keys
}

// verify returns the stable subject of a valid assertion, or an empty string.
func verify(assertion, aud string, keys map[string]string) string {
	if len(assertion) > 16384 || aud == "" {
		return ""
	}
	c := &jwt.RegisteredClaims{}
	token, err := jwt.ParseWithClaims(assertion, c, func(t *jwt.Token) (any, error) {
		id, _ := t.Header["kid"].(string)
		if id == "" {
			return nil, errors.New("missing key ID")
		}
		return jwt.ParseECPublicKeyFromPEM([]byte(keys[id]))
	}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer(iapIssuer), jwt.WithAudience(aud), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(30*time.Second))
	if err == nil && token.Valid && subject.MatchString(c.Subject) && len(c.Audience) == 1 && c.IssuedAt != nil && c.ExpiresAt.After(c.IssuedAt.Time) && c.ExpiresAt.Sub(c.IssuedAt.Time) <= 11*time.Minute {
		return c.Subject
	}
	return ""
}

// iapBoundary accepts identity only from a verified assertion. Plain identity
// headers never reach the app, and unknown subjects are always refused.
func iapBoundary(g *gate, a app, aud, origin string, keys *keyCache) http.HandlerFunc {
	a.UnknownUsers = "deny"
	return func(w http.ResponseWriter, r *http.Request) {
		assertion, ok := single(r.Header, "X-Goog-IAP-JWT-Assertion")
		sub := ""
		if ok {
			sub = verify(assertion, aud, keys.load(r.Context()))
		}
		if sub == "" {
			refuse(w, 403, "Forbidden")
			return
		}
		g.forward(w, r, a, identity{iapIssuer, sub}, origin, func() bool { return true })
	}
}

func iapServer() error {
	aud, name, host := os.Getenv("IAP_AUDIENCE"), os.Getenv("IAP_UPSTREAM"), os.Getenv("PUBLIC_HOST")
	if !strings.HasPrefix(aud, "/projects/") || !domain.MatchString(host) {
		return errors.New("set IAP_AUDIENCE, IAP_UPSTREAM and PUBLIC_HOST")
	}
	p, err := readPolicy(configDir + "policy.json")
	if err != nil {
		return err
	}
	if _, ok := p.Upstreams[name]; !ok {
		return errors.New("IAP_UPSTREAM is not in the policy")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err == nil {
		err = errors.Join(os.WriteFile(dir+"policy.json", b, 0600), os.WriteFile(dir+"iap", []byte(name), 0600))
	}
	if err != nil {
		return err
	}
	g := newGate(p, newInstaller())
	if _, err := g.links.history(); err != nil {
		return err
	}
	srv := server(iapBoundary(g, app{Name: name, Upstream: name}, aud, "https://"+host, &keyCache{}))
	srv.Addr = ":8080"
	return srv.ListenAndServe()
}
