package main

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const (
	callbackPath  = "/_gateway/callback"
	signedOutPath = "/_gateway/signed-out"
	// Loopback listener that only reports which generation is being served.
	controlPort = 15999
	cookieMark  = "gw_"
)

const baseConfig = `ServerRoot /etc/apache2
Include mods-enabled/*.load
Include mods-enabled/reqtimeout.conf
ServerName 127.0.0.1
UseCanonicalName On
ServerTokens Prod
ServerSignature Off
TraceEnable Off
HttpProtocolOptions Strict
AllowEncodedSlashes Off
Timeout 30
PidFile /tmp/sso/httpd.pid
DefaultRuntimeDir /tmp/sso
TypesConfig /etc/mime.types
ErrorLog /dev/null
LogLevel warn
StartServers 2
ServerLimit 8
ThreadsPerChild 32
MinSpareThreads 16
MaxSpareThreads 96
MaxRequestWorkers 256
GracefulShutdownTimeout 30
OIDCCacheType file
OIDCCacheDir /tmp/sso/cache
OIDCCacheEncrypt On
OIDCCacheFileCleanInterval 60
User www-data
Group www-data
DocumentRoot /tmp/sso/public
<Directory />
 Require all denied
</Directory>
Header always set X-Content-Type-Options "nosniff"
Header always set Cache-Control "no-store" "expr=%{REQUEST_STATUS} -ge 400"
`

// Every header the boundary trusts. Apache drops inbound copies before any
// other processing and sets them from verified claims only.
var claimHeaders = []struct{ name, claim string }{
	{"X-Gateway-Issuer", "iss"}, {"X-Gateway-Subject", "sub"}, {"X-Gateway-Object", "oid"},
	{"X-Gateway-Tenant", "tid"}, {"X-Gateway-Domain", "hd"}, {"X-Gateway-Groups", "groups"},
}

// render is a pure function of two validated documents. The generation is
// the content hash, so the same input always yields the same bytes.
func render(c *catalog, p *policy, generation string) string {
	var b strings.Builder
	b.WriteString(baseConfig)
	fmt.Fprintf(&b, `Listen 127.0.0.1:%[1]d
<VirtualHost 127.0.0.1:%[1]d>
 Header always set X-Gateway-Generation "%[2]s"
 <Location />
  Require all denied
 </Location>
</VirtualHost>
`, controlPort, generation)
	seen := map[int]bool{}
	for _, name := range slices.Sorted(maps.Keys(p.Providers)) {
		port := p.Providers[name].Listen
		if seen[port] {
			continue
		}
		seen[port] = true
		// The first virtual host on a port answers unknown Host values.
		fmt.Fprintf(&b, `Listen %[1]d
<VirtualHost *:%[1]d>
 ServerName unknown-host.invalid
 <Location />
  Require all denied
 </Location>
</VirtualHost>
`, port)
	}
	for _, name := range slices.Sorted(maps.Keys(p.Providers)) {
		pr := p.Providers[name]
		var shared []app
		for _, a := range c.Apps {
			if a.Provider == name && a.Path != "" {
				shared = append(shared, a)
			}
		}
		site(&b, p, pr, pr.PublicURL, shared)
		for _, a := range c.Apps {
			if a.Provider == name && a.Host != "" {
				site(&b, p, pr, a.origin(pr), []app{a})
			}
		}
	}
	return b.String()
}

func site(b *strings.Builder, p *policy, pr *provider, origin string, apps []app) {
	fmt.Fprintf(b, "<VirtualHost *:%d>\n", pr.Listen)
	returns := []string{regexp.QuoteMeta(signedOutPath)}
	for _, a := range apps {
		returns = append(returns, regexp.QuoteMeta(a.root()))
	}
	u, _ := url.Parse(origin)
	serverName := origin
	if u.Port() == "" {
		serverName += ":443"
	}
	fmt.Fprintf(b, `ServerName %[1]s
OIDCClientID %[2]s
Include /tmp/sso/%[3]s.secret
OIDCRedirectURI %[4]s%[5]s
OIDCRedirectURLsAllowed ^%[6]s(%[7]s)$
OIDCDefaultLoggedOutURL %[4]s%[8]s
OIDCCookie %[9]ssession_%[3]s
OIDCStateCookiePrefix %[9]sstate_
OIDCStateMaxNumberOfCookies 7 true
OIDCPKCEMethod S256
OIDCRemoteUserClaim %[10]s
OIDCPassClaimsAs environment
OIDCPassAccessToken Off
OIDCUnAutzAction 403
LimitRequestBody %[11]d
`, serverName, pr.ClientID, pr.name, origin, callbackPath, regexp.QuoteMeta(origin), strings.Join(returns, "|"), signedOutPath, cookieMark, pr.subjectClaim(), p.Limits.BodyMB<<20)
	b.WriteString(pr.settings())
	b.WriteString("RequestHeader unset X-Gateway-App early\n")
	for _, h := range claimHeaders {
		fmt.Fprintf(b, "RequestHeader unset %s early\n", h.name)
	}
	for _, a := range apps {
		location(b, p, pr, a)
	}
	// Later sections win, so an app that owns / cannot cover these two.
	fmt.Fprintf(b, `<Location %[1]s>
 AuthType openid-connect
 Require valid-user
 ProxyPass !
 Header always set Referrer-Policy "no-referrer"
</Location>
Alias %[2]s /tmp/sso/public/signed-out
<Location %[2]s>
 ForceType text/plain
 Require all granted
 ProxyPass !
</Location>
`, callbackPath, signedOutPath)
	if pr.synthetic && origin == pr.PublicURL {
		fmt.Fprintf(b, `ProxyPass /id/ unix:/tmp/sso/%[1]s.id|http://%[1]s-id.internal/
<Location /id/>
 Require all granted
</Location>
`, pr.name)
	}
	b.WriteString("</VirtualHost>\n")
}

func location(b *strings.Builder, p *policy, pr *provider, a app) {
	fmt.Fprintf(b, "<Location %s>\n AuthType openid-connect\n <RequireAll>\n  Require claim iss:%s\n", a.root(), pr.issuer())
	if pr.Kind == "google" {
		fmt.Fprintf(b, "  Require claim hd:%s\n", a.Require.Domain)
	} else {
		fmt.Fprintf(b, "  Require claim tid:%s\n", a.Require.Tenant)
	}
	if len(a.Require.Groups) > 0 {
		b.WriteString("  <RequireAny>\n")
		for _, g := range a.Require.Groups {
			fmt.Fprintf(b, "   Require claim groups:%s\n", g)
		}
		b.WriteString("  </RequireAny>\n")
	}
	fmt.Fprintf(b, " </RequireAll>\n AuthzSendForbiddenOnFailure On\n RequestHeader set X-Gateway-App %s\n", a.Name)
	for _, h := range claimHeaders {
		fmt.Fprintf(b, " RequestHeader set %s \"expr=%%{reqenv:OIDC_CLAIM_%s}\"\n", h.name, h.claim)
	}
	// Apache closes idle connections first, otherwise a POST can meet a socket
	// that the boundary is just closing.
	fmt.Fprintf(b, ` RequestHeader unset Authorization
 ProxyPass unix:/tmp/sso/boundary.sock|http://boundary.internal%s upgrade=websocket flushpackets=on ttl=5 timeout=%d
</Location>
`, a.root(), max(p.Limits.ResponseS+5, 60*p.Limits.StreamMinutes+5))
}

func (p *provider) subjectClaim() string {
	if p.Kind == "google" {
		return "sub"
	}
	return "oid"
}

func (p *provider) settings() string {
	if p.synthetic {
		return fmt.Sprintf(`OIDCProviderIssuer %[1]s
OIDCProviderAuthorizationEndpoint %[1]s/id/authorize
OIDCProviderTokenEndpoint %[1]s/id/token
OIDCProviderJwksUri %[1]s/id/keys
OIDCSessionInactivityTimeout 10
`, p.PublicURL)
	}
	discovery := p.issuer() + "/.well-known/openid-configuration"
	return fmt.Sprintf(`OIDCProviderMetadataURL %s
OIDCProviderTokenEndpointAuth client_secret_post
OIDCSessionInactivityTimeout 300
OIDCSessionMaxDuration 1800
OIDCSSLValidateServer On
RequestHeader unset Forwarded early
RequestHeader unset X-Forwarded-Host early
RequestHeader set X-Forwarded-Proto https early
RequestHeader set X-Forwarded-Port 443 early
OIDCXForwardedHeaders X-Forwarded-Proto X-Forwarded-Port
`, discovery)
}
