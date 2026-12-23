package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type profile struct{ provider, host, organization, client, subject string }

var domain = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}([.][a-z0-9][a-z0-9-]{0,62})+$`)
var uuid = regexp.MustCompile(`^[a-f0-9]{8}-([a-f0-9]{4}-){3}[a-f0-9]{12}$`)
var opaqueID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)

func (p profile) valid() bool {
	if !domain.MatchString(p.host) || len(p.host) > 253 || !opaqueID.MatchString(p.client) || !opaqueID.MatchString(p.subject) {
		return false
	}
	switch p.provider {
	case "google":
		return domain.MatchString(p.organization) && len(p.organization) <= 253
	case "entra":
		return uuid.MatchString(p.organization) && uuid.MatchString(p.subject) && uuid.MatchString(p.client)
	}
	return false
}
func (p profile) claim() string {
	if p.provider == "google" {
		return "hd:" + p.organization
	}
	return "tid:" + p.organization
}
func (p profile) settings() string {
	metadata := "https://accounts.google.com/.well-known/openid-configuration"
	if p.provider == "entra" {
		metadata = "https://login.microsoftonline.com/" + p.organization + "/v2.0/.well-known/openid-configuration"
	}
	return fmt.Sprintf(`ServerName https://%[1]s:443
OIDCProviderMetadataURL %[2]s
OIDCProviderTokenEndpointAuth client_secret_post
OIDCClientID %[3]s
Include /tmp/sso/live.secret
OIDCRedirectURI https://%[1]s/callback
OIDCRedirectURLsAllowed ^https://%[4]s/(reports/|orders/)$
OIDCSessionInactivityTimeout 300
OIDCSessionMaxDuration 1800
OIDCSSLValidateServer On
RequestHeader unset Forwarded early
RequestHeader unset X-Forwarded-Host early
RequestHeader set X-Forwarded-Proto https early
RequestHeader set X-Forwarded-Port 443 early
OIDCXForwardedHeaders X-Forwarded-Proto X-Forwarded-Port
`, p.host, metadata, p.client, regexp.QuoteMeta(p.host))
}

// Only an operator may supply the client secret. It never enters a route diff.
func live(mode string) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(dir+"public", 0700); err != nil {
		return err
	}
	for _, pr := range providers {
		if mode != "check-providers" && mode != pr.name {
			continue
		}
		p := profile{pr.name, os.Getenv("PUBLIC_HOST"), os.Getenv("ORGANIZATION"), os.Getenv("CLIENT_ID"), os.Getenv("ALLOWED_SUBJECT")}
		secret := ""
		if mode == "check-providers" {
			id := "11111111-2222-4333-8444-555555555555"
			p = profile{pr.name, "test.example", id, id, id}
			if pr.name == "google" {
				p.organization = "studio.example"
			}
			secret = rand.Text()
		} else {
			raw, err := os.ReadFile("/run/policy/client-secret")
			if err != nil {
				return errors.New("mount client-secret read-only")
			}
			secret = strings.TrimSuffix(string(raw), "\n")
		}
		if !p.valid() || !regexp.MustCompile(`^[A-Za-z0-9._~-]{12,512}$`).MatchString(secret) {
			return errors.New("invalid provider settings, see docs/providers.md")
		}
		if err := os.WriteFile(dir+"live.secret", fmt.Appendf(nil, "OIDCClientSecret %s\nOIDCCryptoPassphrase %s\n", secret, rand.Text()), 0600); err != nil {
			return err
		}
		app, account := "reports", "local-17"
		if pr.name == "entra" {
			app, account = "orders", "local-92"
		}
		base := strings.Replace(baseConfig, "Listen 18080\nListen 18081", "Listen "+pr.port, 1)
		config := base + routes([]string{app + "," + pr.name}, &p)
		if err := os.WriteFile(dir+"live.conf", []byte(config), 0600); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		err := exec.CommandContext(ctx, "apache2", "-t", "-f", dir+"live.conf").Run()
		cancel()
		if err != nil {
			return errors.New("provider configuration failed apache2 -t")
		}
		if mode == "check-providers" {
			fmt.Println(pr.name, "syntax OK")
			continue
		}
		if err := socket(app+".origin", legacy(app)); err != nil {
			return err
		}
		client := originClient(app)
		if err := socket(app+".sock", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ids := r.Header.Values("X-Gateway-Subject")
			if len(ids) != 1 || ids[0] != p.subject {
				w.WriteHeader(403)
				return
			}
			relay(client, w, r, account)
		})); err != nil {
			return err
		}
		return serveApache()
	}
	return nil
}
