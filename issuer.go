package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sync"
	"time"
)

var codec = base64.RawURLEncoding

func encode(v any) string { b, _ := json.Marshal(v); return codec.EncodeToString(b) }

type grant struct {
	nonce, pkce, user, callback string
	until                       time.Time
}
type issuer struct {
	p      *provider
	secret string
	active func() (*catalog, error)
	mu     sync.Mutex
	key    *rsa.PrivateKey
	kid    string
	codes  map[string]grant
}

func startIssuer(p *provider, active func() (*catalog, error)) error {
	i := &issuer{p: p, secret: rand.Text(), active: active, codes: map[string]grant{}}
	if err := i.rotate(); err != nil {
		return err
	}
	if err := os.WriteFile(dir+p.name+".secret", fmt.Appendf(nil, "OIDCClientSecret %s\nOIDCCryptoPassphrase %s\n", i.secret, rand.Text()), 0600); err != nil {
		return err
	}
	return socket(p.name+".id", i)
}
func (i *issuer) rotate() error {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err == nil {
		i.key = key
		i.kid = rand.Text()
	}
	return err
}

// This local identity chooser deliberately has no password database.
func (i *issuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(400)
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/keys":
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kid": i.kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": codec.EncodeToString(i.key.N.Bytes()), "e": "AQAB"}}})
	case "/authorize":
		i.authorize(w, r)
	case "/token":
		i.token(w, r)
	default:
		w.WriteHeader(404)
	}
}

// registered lists the exact callbacks a real provider would have on file:
// one for the shared host and one per app with its own host.
func (i *issuer) registered(uri string) bool {
	if uri == i.p.PublicURL+callbackPath {
		return true
	}
	c, err := i.active()
	return err == nil && slices.ContainsFunc(c.Apps, func(a app) bool {
		return a.Provider == i.p.name && a.Host != "" && uri == a.origin(i.p)+callbackPath
	})
}

func (i *issuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cb := q.Get("redirect_uri")
	if q.Get("client_id") != "desk" || !i.registered(cb) || q.Get("response_type") != "code" || q.Get("state") == "" || q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 {
		w.WriteHeader(400)
		return
	}
	if r.Method == "GET" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><title>Account chooser</title><h1>Synthetic %s login</h1><form method="post">
 <button name="user" value="member">Member</button>
 <button name="user" value="renamed">Member with new email</button>
 <button name="user" value="unmapped">Unmapped colleague</button>
 <button name="user" value="nogroup">Colleague outside the group</button>
 <button name="user" value="guest">Other organization</button>
 <button name="user" value="rotate">Rotate key and sign in</button>
 <button name="user" value="outage">Provider unavailable</button></form>`, i.p.name)
		return
	}
	user := r.PostForm.Get("user")
	switch user {
	case "rotate":
		if i.rotate() != nil {
			w.WriteHeader(500)
			return
		}
	case "outage":
		http.Error(w, "Synthetic outage", 503)
		return
	case "member", "renamed", "guest", "unmapped", "nogroup":
	default:
		w.WriteHeader(400)
		return
	}
	now := time.Now()
	for k, g := range i.codes {
		if now.After(g.until) {
			delete(i.codes, k)
		}
	}
	if len(i.codes) >= 128 {
		w.WriteHeader(429)
		return
	}
	code := rand.Text()
	i.codes[code] = grant{q.Get("nonce"), q.Get("code_challenge"), user, cb, now.Add(time.Minute)}
	http.Redirect(w, r, cb+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), 303)
}

func (i *issuer) token(w http.ResponseWriter, r *http.Request) {
	u, p, _ := r.BasicAuth()
	if r.Method != "POST" || u != "desk" || p != i.secret || r.PostForm.Get("grant_type") != "authorization_code" {
		w.WriteHeader(401)
		return
	}
	code := r.PostForm.Get("code")
	g, ok := i.codes[code]
	delete(i.codes, code)
	proof := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || time.Now().After(g.until) || codec.EncodeToString(proof[:]) != g.pkce || r.PostForm.Get("redirect_uri") != g.callback {
		w.WriteHeader(400)
		return
	}
	now := time.Now().Unix()
	claims := map[string]any{"iss": i.p.issuer(), "sub": "g17", "nonce": g.nonce, "iat": now, "exp": now + 300, "aud": "desk", "email": "alex@studio.example"}
	if g.user == "renamed" {
		claims["email"] = "alex-new@studio.example"
	}
	if i.p.Kind == "google" {
		claims["hd"] = "studio.example"
		if g.user == "guest" {
			claims["hd"] = "outside.example"
		}
	} else {
		claims["sub"] = "e92"
		claims["oid"] = labObject
		claims["tid"] = labTenant
		claims["groups"] = []string{"dddddddd-0000-4000-8000-00000000000d", labGroup}
		if g.user == "guest" {
			claims["tid"] = otherTenant
		}
		if g.user == "nogroup" {
			claims["groups"] = []string{"dddddddd-0000-4000-8000-00000000000d"}
		}
	}
	if g.user == "unmapped" {
		claims["sub"] = "other"
		claims["oid"] = "00000000-0000-4000-8000-000000000404"
	}
	input := encode(map[string]string{"alg": "RS256", "kid": i.kid, "typ": "JWT"}) + "." + encode(claims)
	hash := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, hash[:])
	if err != nil {
		w.WriteHeader(500)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"id_token": input + "." + codec.EncodeToString(sig), "token_type": "Bearer", "access_token": rand.Text(), "expires_in": 300})
}
