package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestOneTimeGrant(t *testing.T) {
	p := testPolicy(t)
	i := &issuer{p: p.Providers["google"], secret: rand.Text(), codes: map[string]grant{}}
	if err := i.rotate(); err != nil {
		t.Fatal(err)
	}
	challenge := sha256.Sum256([]byte("correct"))
	add := func() {
		i.codes["once"] = grant{"nonce", codec.EncodeToString(challenge[:]), "member", i.p.PublicURL + callbackPath, time.Now().Add(time.Minute)}
	}
	exchange := func(verifier, callback string) int {
		data := url.Values{"grant_type": {"authorization_code"}, "code": {"once"}, "code_verifier": {verifier}, "redirect_uri": {callback}}
		r := httptest.NewRequest("POST", "/token", strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("desk", i.secret)
		w := httptest.NewRecorder()
		i.ServeHTTP(w, r)
		return w.Code
	}
	callback := i.p.PublicURL + callbackPath
	add()
	if exchange("correct", callback+"/other") != 400 {
		t.Fatal("grant accepted for another callback")
	}
	add()
	if exchange("incorrect", callback) != 400 {
		t.Fatal("incorrect verifier accepted")
	}
	add()
	if exchange("correct", callback) != 200 || exchange("correct", callback) != 400 {
		t.Fatal("grant must work exactly once")
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIAP(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keys := &keyCache{keys: map[string]string{"known": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))}, until: time.Now().Add(time.Hour)}
	const aud = "/projects/123/global/backendServices/456"
	const sub = "accounts.google.com:17"
	count := 0
	g := testGate(t, testPolicy(t), nil)
	mustLink(t, g.links, "desk", identity{iapIssuer, sub}, "local-17")
	g.proxies = map[string]http.RoundTripper{"reports": transport(func(r *http.Request) (*http.Response, error) {
		count++
		for name := range r.Header {
			if strings.HasPrefix(name, "X-Goog-") {
				t.Fatal("assertion header reached origin")
			}
		}
		if v := r.Header.Values("X-User"); len(v) != 1 || v[0] != "local-17" {
			t.Fatal("untrusted header reached origin")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})}
	h := iapBoundary(g, app{Name: "reports", Upstream: "reports", UnknownUsers: "provision"}, aud, "https://iap.example", keys)
	for _, scenario := range []string{"valid", "skew", "expired", "future", "too long", "unknown key", "missing iat", "wrong issuer", "wrong audience", "wrong subject", "invalid signature", "duplicate", "email only"} {
		t.Run(scenario, func(t *testing.T) {
			now := time.Now().Unix()
			claims := jwt.MapClaims{"sub": sub, "aud": aud, "iss": iapIssuer, "iat": now, "exp": now + 600}
			kid := "known"
			signer := key
			want := 403
			switch scenario {
			case "valid":
				want = 200
			case "skew":
				claims["iat"] = now + 15
				claims["exp"] = now + 675
				want = 200
			case "expired":
				claims["iat"] = now - 660
				claims["exp"] = now - 60
			case "future":
				claims["iat"] = now + 90
			case "too long":
				claims["exp"] = now + 661
			case "unknown key":
				kid = "other"
			case "wrong issuer":
				claims["iss"] = "https://accounts.google.com"
			case "wrong audience":
				claims["aud"] = aud + "9"
			case "wrong subject":
				claims["sub"] = "other"
			case "missing iat":
				delete(claims, "iat")
			case "invalid signature":
				signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
			tok.Header["kid"] = kid
			assertion, err := tok.SignedString(signer)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("X-User", "forged")
			r.Header.Set("X-Goog-Authenticated-User-Email", "alex@studio.example")
			if scenario != "email only" {
				r.Header.Set("X-Goog-IAP-JWT-Assertion", assertion)
			}
			if scenario == "duplicate" {
				r.Header.Add("X-Goog-IAP-JWT-Assertion", assertion)
			}
			w := httptest.NewRecorder()
			h(w, r)
			if w.Code != want {
				t.Fatalf("HTTP %d, want %d", w.Code, want)
			}
		})
	}
	if count != 2 {
		t.Fatal("unexpected origin call count")
	}
}

func TestPortPair(t *testing.T) {
	for _, bad := range []string{"-1", "80", "08080", "65535", "18080\nListen 80", "15999", "15998"} {
		if _, err := ports(bad); err == nil {
			t.Fatal("unsafe or ambiguous port", bad)
		}
	}
	if n, err := ports("65534"); err != nil || n != 65534 {
		t.Fatal("valid port rejected")
	}
}
