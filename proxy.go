package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// gate turns a verified identity into a request to the legacy app. It repeats
// the catalog's policy check, so a rendering mistake in Apache fails closed here.
type gate struct {
	policy  *policy
	links   *journal
	waiting *waiting
	active  func() (*catalog, error)
	recheck time.Duration
	audit   *slog.Logger

	mu      sync.Mutex
	proxies map[string]http.RoundTripper
}

// identityFamily holds headers that popular apps and gateways accept as proof
// of identity. None may come from the browser, whatever this app reads.
var identityFamily = []string{"remote-user", "x-remote-user", "x-remote-email", "x-remote-groups", "x-user", "x-user-id", "x-email", "x-webauth-user", "x-webauth-email", "x-webauth-fullname", "x-authenticated-user", "x-client-cert", "authorization", "proxy-authorization", "forwarded", "x-real-ip", "x-original-url", "x-rewrite-url", "x-original-host", "x-host", "true-client-ip", "x-client-ip"}
var identityPrefixes = []string{"x-gateway-", "x-forwarded-", "x-auth-request-", "x-goog-", "x-ms-client-", "x-ms-token-", "oidc-", "x-amzn-oidc-", "cf-access-"}

// reserved reports whether the operator may not choose name as the identity
// header, because the gateway gives it another meaning.
func reserved(name string) bool {
	name = strings.ToLower(name)
	return strings.HasPrefix(name, "x-gateway-") || slices.Contains([]string{"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-prefix", "x-content-type-options"}, name)
}

// clean removes everything a legacy app could mistake for identity. CGI, WSGI and PHP
// turn every punctuation mark into an underscore, so X_User, X.User and
// X-User all become HTTP_X_USER there. Names with anything but letters, digits
// and hyphens are therefore dropped, not normalized.
func clean(h http.Header, identityHeader string) {
	for name := range h {
		plain := true
		for i := range len(name) {
			c := name[i]
			plain = plain && (c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z')
		}
		lower := strings.ToLower(name)
		if !plain || lower == strings.ToLower(identityHeader) || slices.Contains(identityFamily, lower) || slices.ContainsFunc(identityPrefixes, func(p string) bool { return strings.HasPrefix(lower, p) }) {
			delete(h, name)
		}
	}
	// The app gets its own cookies and never the gateway's session.
	var keep []string
	for _, line := range h["Cookie"] {
		for pair := range strings.SplitSeq(line, ";") {
			pair = strings.TrimSpace(pair)
			name, _, _ := strings.Cut(pair, "=")
			if pair != "" && !gatewayCookie(name) {
				keep = append(keep, pair)
			}
		}
	}
	delete(h, "Cookie")
	if len(keep) > 0 {
		h.Set("Cookie", strings.Join(keep, "; "))
	}
}

func gatewayCookie(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.Trim(name, " \t\"")), cookieMark)
}

// single returns a header that must be present exactly once.
func single(h http.Header, name string) (string, bool) {
	v := h[http.CanonicalHeaderKey(name)]
	if len(v) != 1 || v[0] == "" {
		return "", false
	}
	return v[0], true
}

// permitted checks verified claims against one catalog entry and derives the
// stable identity.
func permitted(a app, pr *provider, h http.Header) (identity, bool) {
	issuer, ok := single(h, "X-Gateway-Issuer")
	if !ok || issuer != pr.issuer() {
		return identity{}, false
	}
	switch pr.Kind {
	case "google":
		id, ok := single(h, "X-Gateway-Subject")
		hd, found := single(h, "X-Gateway-Domain")
		return identity{issuer, id}, ok && found && opaqueID.MatchString(id) && hd == a.Require.Domain
	case "entra":
		id, ok := single(h, "X-Gateway-Object")
		tid, found := single(h, "X-Gateway-Tenant")
		if !ok || !found || !uuid.MatchString(id) || tid != a.Require.Tenant {
			return identity{}, false
		}
		if len(a.Require.Groups) > 0 {
			held, _ := single(h, "X-Gateway-Groups")
			if !slices.ContainsFunc(strings.Split(held, ","), func(g string) bool { return slices.Contains(a.Require.Groups, g) }) {
				return identity{}, false
			}
		}
		return identity{issuer, tid + "/" + id}, true
	}
	return identity{}, false
}

// ServeHTTP handles requests from Apache on the private socket.
func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, ok := single(r.Header, "X-Gateway-App")
	if !ok {
		refuse(w, 403, "Forbidden")
		return
	}
	find := func() (app, bool) {
		c, err := g.active()
		if err != nil {
			return app{}, false
		}
		i := slices.IndexFunc(c.Apps, func(a app) bool { return a.Name == name })
		if i < 0 {
			return app{}, false
		}
		return c.Apps[i], true
	}
	a, ok := find()
	if !ok {
		refuse(w, 403, "Forbidden")
		return
	}
	pr := g.policy.Providers[a.Provider]
	claims := r.Header.Clone()
	id, ok := permitted(a, pr, claims)
	if !ok {
		refuse(w, 403, "Forbidden")
		return
	}
	g.forward(w, r, a, id, a.origin(pr), func() bool {
		now, ok := find()
		if !ok || now.Upstream != a.Upstream {
			return false
		}
		_, ok = permitted(now, pr, claims)
		return ok
	})
}

func refuse(w http.ResponseWriter, code int, text string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, text, code)
}

// resolve applies the unknown user policy.
func (g *gate) resolve(a app, realm string, id identity) (string, error) {
	user, err := g.links.account(realm, id)
	if err != nil || user != "" {
		return user, err
	}
	if a.UnknownUsers != "provision" {
		return "", nil
	}
	user = provisioned(realm, id)
	_, err = g.links.commit(change{Op: "provision", By: "gateway", Reason: "first sign-in to " + a.Name, Realm: realm, ID: id, Account: user})
	if errors.Is(err, errConflict) {
		// A parallel first request or an operator may have won.
		return g.links.account(realm, id)
	}
	return user, err
}

// forward proxies one authorized request. still is asked again while a long
// stream is open.
func (g *gate) forward(w http.ResponseWriter, r *http.Request, a app, id identity, origin string, still func() bool) {
	start := time.Now()
	up := g.policy.Upstreams[a.Upstream]
	user, err := g.resolve(a, up.Accounts, id)
	if err != nil {
		g.audit.Error("account store unavailable", "app", a.Name, "error", err)
		refuse(w, 503, "Account mapping unavailable")
		return
	}
	if user == "" {
		ref := reference(up.Accounts, id)
		g.waiting.add(refused{ref, a.Name, up.Accounts, id, start.UTC()})
		g.audit.Info("refused", "app", a.Name, "ref", ref)
		refuse(w, 403, "No account mapping. Give the operator this reference: "+ref)
		return
	}
	if r.Method == "CONNECT" || r.Method == "TRACE" {
		refuse(w, 405, "Method not allowed")
		return
	}
	// Browsers attach cookies to cross-site WebSocket handshakes and most
	// legacy apps never look at Origin.
	if r.Header.Get("Upgrade") != "" && (!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || len(r.Header["Origin"]) != 1 || r.Header.Get("Origin") != origin) {
		refuse(w, 403, "Cross-origin upgrade refused")
		return
	}
	inner := "/" + strings.TrimPrefix(r.URL.Path, a.root())
	if !strings.HasPrefix(r.URL.Path, a.root()) || strings.HasPrefix(inner, "//") {
		refuse(w, 404, "Not found")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(g.policy.Limits.StreamMinutes)*time.Minute)
	defer cancel()
	go func() {
		tick := time.NewTicker(g.recheck)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if now, err := g.links.account(up.Accounts, id); err != nil || now != user || !still() {
					cancel()
					return
				}
			}
		}
	}()
	r = r.WithContext(ctx)
	r.Body = http.MaxBytesReader(w, r.Body, int64(g.policy.Limits.BodyMB)<<20)
	target, transport := g.dial(a.Upstream, up)
	public, _ := url.Parse(origin)
	status := 0
	proxy := httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		ErrorLog:      slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
		// Rewrite runs after hop-by-hop headers and everything named by the
		// client's Connection header are gone, so they cannot remove ours.
		Rewrite: func(p *httputil.ProxyRequest) {
			peer := p.In.Header["X-Forwarded-For"]
			clean(p.Out.Header, up.IdentityHeader)
			p.Out.URL.Scheme, p.Out.URL.Host = target.Scheme, target.Host
			p.Out.URL.Path, p.Out.URL.RawPath = inner, ""
			if a.Path == "" {
				p.Out.URL.RawPath = p.In.URL.RawPath
			}
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			p.Out.Host = public.Host
			p.Out.Header.Set(up.IdentityHeader, user)
			p.Out.Header.Set("X-Forwarded-Proto", public.Scheme)
			p.Out.Header.Set("X-Forwarded-Host", public.Host)
			if a.Path != "" {
				p.Out.Header.Set("X-Forwarded-Prefix", strings.TrimSuffix(a.Path, "/"))
			}
			if len(peer) > 0 {
				// Only the last hop was added by our own Apache.
				all := strings.Split(peer[len(peer)-1], ",")
				p.Out.Header.Set("X-Forwarded-For", strings.TrimSpace(all[len(all)-1]))
			}
		},
		ModifyResponse: func(res *http.Response) error {
			status = res.StatusCode
			respond(res, a, target, public)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var tooLarge *http.MaxBytesError
			var timeout net.Error
			switch {
			case errors.As(err, &tooLarge):
				status = 413
			case errors.As(err, &timeout) && timeout.Timeout():
				status = 504
			default:
				status = 502
			}
			refuse(w, status, http.StatusText(status))
		},
	}
	defer func() {
		// No path, query, header or cookie: they may hold personal data.
		g.audit.Info("request", "app", a.Name, "account", user, "method", r.Method, "status", status, "ms", time.Since(start).Milliseconds())
	}()
	proxy.ServeHTTP(w, r)
}

// respond adapts the app's answer to its public address.
func respond(res *http.Response, a app, target, public *url.URL) {
	h := res.Header
	for name := range h {
		if strings.HasPrefix(strings.ToLower(name), "x-gateway-") {
			delete(h, name)
		}
	}
	h.Del("X-Content-Type-Options") // Apache sets it on every response
	if h.Get("Referrer-Policy") == "" {
		h.Set("Referrer-Policy", "same-origin")
	}
	switch cache := strings.ToLower(h.Get("Cache-Control")); {
	case cache == "":
		h.Set("Cache-Control", "no-store")
	case !strings.Contains(cache, "private") && !strings.Contains(cache, "no-store"):
		// Signed-in content must stay out of shared caches.
		var keep []string
		for part := range strings.SplitSeq(cache, ",") {
			if part = strings.TrimSpace(part); part != "public" && !strings.HasPrefix(part, "s-maxage") {
				keep = append(keep, part)
			}
		}
		h.Set("Cache-Control", strings.Join(append(keep, "private"), ", "))
	}
	for _, name := range []string{"Location", "Content-Location"} {
		if v := h.Get(name); v != "" {
			h.Set(name, relocate(v, a, target, public))
		}
	}
	var cookies []string
	for _, line := range h["Set-Cookie"] {
		if line, ok := recookie(line, a, public.Scheme == "https"); ok {
			cookies = append(cookies, line)
		}
	}
	delete(h, "Set-Cookie")
	if len(cookies) > 0 {
		h["Set-Cookie"] = cookies
	}
}

// relocate maps redirects to the private address, or to the app's idea of
// its root, back to the public address. Other sites are left alone.
func relocate(raw string, a app, target, public *url.URL) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	ours := u.Host != "" && (strings.EqualFold(u.Host, target.Host) || strings.EqualFold(u.Host, public.Host))
	if u.Host != "" && !ours {
		return raw
	}
	if ours {
		u.Scheme, u.Host = public.Scheme, public.Host
	}
	if a.Path != "" && strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, a.Path) {
		u.Path = strings.TrimSuffix(a.Path, "/") + u.Path
		if u.RawPath != "" {
			u.RawPath = strings.TrimSuffix(a.Path, "/") + u.RawPath
		}
	}
	return u.String()
}

// recookie keeps an app's cookie on its own host and path. An app may not set
// a cookie with a gateway name, which would allow session fixation.
func recookie(line string, a app, secure bool) (string, bool) {
	parts := strings.Split(line, ";")
	name, _, found := strings.Cut(parts[0], "=")
	if !found || gatewayCookie(name) {
		return "", false
	}
	out := []string{strings.TrimSpace(parts[0])}
	location := ""
	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		key, value, _ := strings.Cut(part, "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "domain", "":
		case "path":
			location = strings.TrimSpace(value)
		case "secure":
			secure = true
		default:
			out = append(out, part)
		}
	}
	if a.Path != "" {
		if !strings.HasPrefix(location, a.Path) {
			location = strings.TrimSuffix(a.Path, "/") + "/" + strings.TrimPrefix(location, "/")
		}
	}
	if location != "" {
		out = append(out, "Path="+location)
	}
	if secure {
		out = append(out, "Secure")
	}
	return strings.Join(out, "; "), true
}

// dial returns the fixed target and a pooled transport for one upstream.
func (g *gate) dial(name string, up upstream) (*url.URL, http.RoundTripper) {
	file, socket := strings.CutPrefix(up.URL, "unix:")
	target := &url.URL{Scheme: "http", Host: name + ".internal"}
	if !socket {
		target, _ = url.Parse(up.URL)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if t := g.proxies[name]; t != nil {
		return target, t
	}
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, _ syscall.RawConn) error {
		at, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		return checkIP(at.Addr())
	}}
	dial := d.DialContext
	if socket {
		dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", file)
		}
	}
	t := &http.Transport{DialContext: dial, Proxy: nil, DisableCompression: true, MaxIdleConnsPerHost: 16, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: time.Duration(g.policy.Limits.ResponseS) * time.Second, MaxResponseHeaderBytes: 64 << 10}
	if g.proxies == nil {
		g.proxies = map[string]http.RoundTripper{}
	}
	g.proxies[name] = t
	return target, t
}

// watch returns the catalog of the live generation. Generations are
// immutable, so the symlink target is a sufficient cache key.
func watch(live string, p *policy) func() (*catalog, error) {
	type loaded struct {
		target string
		c      *catalog
	}
	var last atomic.Pointer[loaded]
	return func() (*catalog, error) {
		target, err := os.Readlink(live)
		if err != nil {
			return nil, err
		}
		if l := last.Load(); l != nil && l.target == target {
			return l.c, nil
		}
		f, err := os.Open(filepath.Join(filepath.Dir(live), target, "catalog.json"))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		c, err := readCatalog(f, p)
		if err != nil {
			return nil, fmt.Errorf("live catalog: %w", err)
		}
		last.Store(&loaded{target, c})
		return c, nil
	}
}
