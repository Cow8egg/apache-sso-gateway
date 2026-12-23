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

func verify(assertion, aud, subject string, keys map[string]string) bool {
	if len(assertion) > 16384 || subject == "" || aud == "" {
		return false
	}
	c := &jwt.RegisteredClaims{}
	token, err := jwt.ParseWithClaims(assertion, c, func(t *jwt.Token) (any, error) {
		id, _ := t.Header["kid"].(string)
		if id == "" {
			return nil, errors.New("missing key ID")
		}
		return jwt.ParseECPublicKeyFromPEM([]byte(keys[id]))
	}, jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer(iapIssuer), jwt.WithAudience(aud), jwt.WithSubject(subject), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(30*time.Second))
	return err == nil && token.Valid && len(c.Audience) == 1 && c.IssuedAt != nil && c.ExpiresAt.After(c.IssuedAt.Time) && c.ExpiresAt.Sub(c.IssuedAt.Time) <= 11*time.Minute
}

func iapBoundary(aud, subject string, keys *keyCache, client *http.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a := r.Header.Values("X-Goog-IAP-JWT-Assertion")
		if len(a) != 1 || !verify(a[0], aud, subject, keys.load(r.Context())) {
			w.WriteHeader(403)
			return
		}
		relay(client, w, r, "local-17")
	}
}

func iapServer() error {
	aud, subject := os.Getenv("IAP_AUDIENCE"), os.Getenv("IAP_SUBJECT")
	if !strings.HasPrefix(aud, "/projects/") || subject == "" {
		return errors.New("set IAP_AUDIENCE and IAP_SUBJECT")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := socket("reports.origin", legacy("reports")); err != nil {
		return err
	}
	srv := server(iapBoundary(aud, subject, &keyCache{}, originClient("reports")))
	srv.Addr = ":8080"
	return srv.ListenAndServe()
}
