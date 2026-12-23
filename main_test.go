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

func TestCatalog(t *testing.T) {
	for _, s := range []string{"", "reports,entra", "orders,google", "orders,entra\norders,entra", "orders,entra\nRequire all granted", "reports,google\x00", strings.Repeat("x", 257), "orders,http://other.invalid"} {
		if _, err := catalog(strings.NewReader(s)); err == nil {
			t.Fatal("accepted out-of-policy row")
		}
	}
	a, err := catalog(strings.NewReader("reports,google\r\norders,entra\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := catalog(strings.NewReader("orders,entra\nreports,google"))
	if err != nil {
		t.Fatal(err)
	}
	if routes(a, nil) != routes(b, nil) {
		t.Fatal("output depended on order")
	}
	for _, directive := range []string{"Require claim hd:studio.example", "Require claim tid:tenant-a", "OIDCRemoteUserClaim sub", "OIDCRemoteUserClaim oid", "OIDCPKCEMethod S256", "RequestHeader unset X-Gateway-Subject early", "OIDCPassClaimsAs none", "OIDCPassAccessToken Off", "AuthzSendForbiddenOnFailure On"} {
		if !strings.Contains(routes(a, nil), directive) {
			t.Fatal("missing", directive)
		}
	}
}

func TestProfiles(t *testing.T) {
	id := "11111111-2222-4333-8444-555555555555"
	for _, p := range []profile{{"google", "google.example", "studio.example", "app.apps.googleusercontent.com", "17"}, {"entra", "entra.example", id, id, id}} {
		if !p.valid() {
			t.Fatal("valid profile rejected")
		}
		s := routes([]string{"reports,google", "orders,entra"}, &p)
		for _, forbidden := range []string{"127.0.0.1", "/id/", "localhost", "tenant-a", "common/", "http://accounts.google.com"} {
			if strings.Contains(s, forbidden) {
				t.Fatal("unexpected provider setting")
			}
		}
		for _, want := range []string{"OIDCSSLValidateServer On", "OIDCRedirectURI https://" + p.host + "/callback", "OIDCProviderMetadataURL https://", "Require claim " + p.claim()} {
			if !strings.Contains(s, want) {
				t.Fatal("missing", want)
			}
		}
		if p.provider == "entra" && !strings.Contains(s, "login.microsoftonline.com/"+id+"/v2.0/") {
			t.Fatal("missing tenant issuer")
		}
		if p.provider == "google" && !strings.Contains(s, "https://accounts.google.com/.well-known/") {
			t.Fatal("incorrect Google metadata")
		}
		bad := p
		bad.host += "\nRequire all granted"
		if bad.valid() {
			t.Fatal("unsafe host")
		}
		bad = p
		bad.organization = "common"
		if bad.valid() {
			t.Fatal("unsafe tenant")
		}
	}
}

func TestOneTimeGrant(t *testing.T) {
	i := &issuer{p: providers[0], secret: rand.Text(), codes: map[string]grant{}}
	if err := i.rotate(); err != nil {
		t.Fatal(err)
	}
	challenge := sha256.Sum256([]byte("correct"))
	add := func() {
		i.codes["once"] = grant{"nonce", codec.EncodeToString(challenge[:]), "member", time.Now().Add(time.Minute)}
	}
	exchange := func(verifier string) int {
		data := url.Values{"grant_type": {"authorization_code"}, "code": {"once"}, "code_verifier": {verifier}, "redirect_uri": {i.p.base() + "/callback"}}
		r := httptest.NewRequest("POST", "/token", strings.NewReader(data.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("desk", i.secret)
		w := httptest.NewRecorder()
		i.ServeHTTP(w, r)
		return w.Code
	}
	add()
	if exchange("incorrect") != 400 {
		t.Fatal("incorrect verifier accepted")
	}
	add()
	if exchange("correct") != 200 || exchange("correct") != 400 {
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
	h := iapBoundary(aud, sub, keys, &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		count++
		if len(r.Header) != 1 || r.Header.Get("X-User") != "local-17" {
			t.Fatal("untrusted header reached origin")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})})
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
	original := append([]provider(nil), providers...)
	defer func() { providers = original }()
	for _, bad := range []string{"-1", "80", "08080", "65535", "18080\nListen 80"} {
		if ports(bad) == nil {
			t.Fatal("unsafe or ambiguous port")
		}
	}
	if ports("65534") != nil || providers[1].port != "65535" {
		t.Fatal("invalid adjacent port assignment")
	}
}
