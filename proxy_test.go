package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testGate(t testing.TB, p *policy, c *catalog) *gate {
	t.Helper()
	folder := t.TempDir()
	return &gate{policy: p, links: openJournal(folder), waiting: &waiting{file: filepath.Join(folder, "pending.json")},
		active: func() (*catalog, error) { return c, nil }, recheck: 20 * time.Millisecond, audit: slog.New(slog.DiscardHandler)}
}

// site starts the boundary in front of the CGI-style app. The app listens on
// a socket because the boundary refuses to dial loopback addresses.
func startSite(t *testing.T) (*gate, *catalog, string) {
	t.Helper()
	p := testPolicy(t)
	p.Limits = limits{BodyMB: 1, ResponseS: 1, StreamMinutes: 1}
	folder, err := os.MkdirTemp("/tmp", "gw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	l, err := net.Listen("unix", folder+"/app")
	if err != nil {
		t.Fatal(err)
	}
	app := &http.Server{Handler: legacy("reports")}
	go app.Serve(l)
	t.Cleanup(func() { app.Close() })
	for _, name := range []string{"reports", "wiki", "gitea"} {
		up := p.Upstreams[name]
		up.URL = "unix:" + folder + "/app"
		up.IdentityHeader = "X-User"
		p.Upstreams[name] = up
	}
	c, err := readCatalog(strings.NewReader(document(reportsRow, `{"name":"wiki","provider":"entra","upstream":"wiki","host":"wiki.entra.localhost","require":{"tenant":"`+labTenant+`","groups":["`+groupA+`"]},"unknown_users":"provision"}`)), p)
	if err != nil {
		t.Fatal(err)
	}
	g := testGate(t, p, c)
	mustLink(t, g.links, "desk", identity{p.Providers["google"].issuer(), "g17"}, "local-17")
	front := httptest.NewServer(g)
	t.Cleanup(front.Close)
	return g, c, front.URL
}

func asGoogle(h http.Header) {
	h.Set("X-Gateway-App", "reports")
	h.Set("X-Gateway-Issuer", "http://127.0.0.1:18080")
	h.Set("X-Gateway-Subject", "g17")
	h.Set("X-Gateway-Domain", "studio.example")
}
func asEntra(h http.Header) {
	h.Set("X-Gateway-App", "wiki")
	h.Set("X-Gateway-Issuer", "http://127.0.0.1:18081")
	h.Set("X-Gateway-Object", labObject)
	h.Set("X-Gateway-Tenant", labTenant)
	h.Set("X-Gateway-Groups", groupB+","+groupA)
}

type echoed struct {
	Method, Path, Query, Host string
	Bytes                     int
	CGI                       map[string]string
}

func call(t *testing.T, method, address string, body io.Reader, edit func(http.Header)) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequest(method, address, body)
	if err != nil {
		t.Fatal(err)
	}
	edit(r.Header)
	res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func TestBoundaryPolicy(t *testing.T) {
	_, _, base := startSite(t)
	for what, edit := range map[string]func(http.Header){
		"no app":             func(h http.Header) { h.Del("X-Gateway-App") },
		"unknown app":        func(h http.Header) { h.Set("X-Gateway-App", "orders") },
		"no issuer":          func(h http.Header) { h.Del("X-Gateway-Issuer") },
		"other issuer":       func(h http.Header) { h.Set("X-Gateway-Issuer", "http://127.0.0.1:18080") },
		"no tenant":          func(h http.Header) { h.Del("X-Gateway-Tenant") },
		"other tenant":       func(h http.Header) { h.Set("X-Gateway-Tenant", otherTenant) },
		"no object":          func(h http.Header) { h.Set("X-Gateway-Object", "") },
		"object is an email": func(h http.Header) { h.Set("X-Gateway-Object", "alex@studio.example") },
		"no groups":          func(h http.Header) { h.Del("X-Gateway-Groups") },
		"other group":        func(h http.Header) { h.Set("X-Gateway-Groups", groupB) },
		"group prefix":       func(h http.Header) { h.Set("X-Gateway-Groups", groupA+"0") },
		"duplicate object":   func(h http.Header) { h.Add("X-Gateway-Object", labObject) },
		"duplicate app":      func(h http.Header) { h.Add("X-Gateway-App", "wiki") },
		"duplicate issuer":   func(h http.Header) { h.Add("X-Gateway-Issuer", "http://127.0.0.1:18081") },
	} {
		if res, _ := call(t, "GET", base+"/echo/", nil, func(h http.Header) { asEntra(h); edit(h) }); res.StatusCode != 403 {
			t.Errorf("%s: HTTP %d", what, res.StatusCode)
		}
	}
	if res, _ := call(t, "GET", base+"/reports/echo/", nil, func(h http.Header) { asGoogle(h); h.Set("X-Gateway-Domain", "outside.example") }); res.StatusCode != 403 {
		t.Error("other Workspace domain accepted")
	}
	if res, body := call(t, "GET", base+"/reports/echo/", nil, func(h http.Header) { asGoogle(h); h.Set("X-Gateway-Subject", "18") }); res.StatusCode != 403 || !strings.Contains(body, "reference: ") {
		t.Error("unknown user must be refused with a reference", res.StatusCode, body)
	}
}

func TestSpoofedHeaders(t *testing.T) {
	_, _, base := startSite(t)
	names := []string{"X-User", "x-user", "X_User", "X_USER", "X.User", "X-USER", "x~user", "X!User", "Remote-User", "Remote_User", "X-Forwarded-User", "X_Forwarded_User", "X-WEBAUTH-USER", "X-Goog-Authenticated-User-Email", "X-Auth-Request-Email", "OIDC_CLAIM_sub", "X-Ms-Client-Principal-Name", "Authorization", "X-Forwarded-Host", "X-Original-Url", "X_Gateway_Subject"}
	for _, connection := range []string{"", "X-User", "X-User, close", "X-Forwarded-Host"} {
		res, body := call(t, "GET", base+"/reports/echo/x", nil, func(h http.Header) {
			for _, name := range names {
				h[name] = []string{"impostor", "impostor"}
			}
			h.Set("Harmless", "kept")
			if connection != "" {
				h.Set("Connection", connection)
			}
			asGoogle(h)
		})
		var got echoed
		if err := json.Unmarshal([]byte(body), &got, json.MatchCaseInsensitiveNames(true)); err != nil {
			t.Fatal(res.StatusCode, body)
		}
		if got.CGI["HTTP_X_USER"] != "local-17" || strings.Contains(body, "impostor") || got.CGI["HTTP_HARMLESS"] != "kept" || got.CGI["HTTP_X_FORWARDED_HOST"] != "127.0.0.1:18080" {
			t.Errorf("Connection %q: %s", connection, body)
		}
		for name := range got.CGI {
			if strings.HasPrefix(name, "HTTP_X_GATEWAY") {
				t.Error("internal header reached the app", name)
			}
		}
	}
}

func FuzzHeaders(f *testing.F) {
	for _, name := range []string{"X_User", "X-User", "x.user", "Remote_User", "Authorization", "X-Gateway-App"} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		h := http.Header{name: {"impostor"}}
		clean(h, "X-WEBAUTH-USER")
		r := &http.Request{Header: h}
		for key, value := range cgi(r) {
			if value != "impostor" {
				continue
			}
			for _, trusted := range []string{"HTTP_X_WEBAUTH_USER", "HTTP_X_USER", "HTTP_REMOTE_USER", "HTTP_X_FORWARDED_USER", "HTTP_AUTHORIZATION", "HTTP_X_GATEWAY_APP"} {
				if key == trusted {
					t.Fatalf("%q reached the app as %s", name, key)
				}
			}
		}
	})
}

func TestProxy(t *testing.T) {
	g, _, base := startSite(t)
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "PROPFIND"} {
		res, body := call(t, method, base+"/reports/echo/a%20b/c?x=1&y=%2F&x=2;z", strings.NewReader("12345"), asGoogle)
		var got echoed
		if err := json.Unmarshal([]byte(body), &got, json.MatchCaseInsensitiveNames(true)); err != nil {
			t.Fatal(err)
		}
		if got.Method != method || got.Path != "/echo/a b/c" || got.Query != "x=1&y=%2F&x=2;z" || got.Bytes != 5 || got.Host != "127.0.0.1:18080" {
			t.Errorf("%s: %+v", method, got)
		}
		if res.Header.Get("Cache-Control") != "max-age=60, private" {
			t.Error("signed-in content is cacheable:", res.Header.Get("Cache-Control"))
		}
	}
	// Form post: redirect and app cookie come back on the app's own path.
	form := url.Values{"note": {"n1"}}.Encode()
	res, _ := call(t, "POST", base+"/reports/save?from=form", strings.NewReader(form), func(h http.Header) {
		asGoogle(h)
		h.Set("Content-Type", "application/x-www-form-urlencoded")
	})
	if res.StatusCode != 303 || res.Header.Get("Location") != "/reports/" || !slices.Equal(res.Header.Values("Set-Cookie"), []string{"saved=n1; HttpOnly; Path=/reports/"}) {
		t.Error(res.StatusCode, res.Header)
	}
	_, body := call(t, "GET", base+"/reports/echo/", nil, func(h http.Header) {
		asGoogle(h)
		h["Cookie"] = []string{`saved=n1; gw_session_google=secret; GW_STATE_1=secret;gw_session_entra=secret`, `theme=dark; "gw_x"=secret`}
	})
	if !strings.Contains(body, `"HTTP_COOKIE":"saved=n1; theme=dark"`) || strings.Contains(body, "secret") {
		t.Error("gateway cookie leaked or app cookie lost", body)
	}
	for size, want := range map[int]int{1 << 20: 200, 1<<20 + 1: 413} {
		for _, chunked := range []bool{false, true} {
			var body io.Reader = bytes.NewReader(make([]byte, size))
			if chunked {
				body = io.MultiReader(body)
			}
			if res, _ := call(t, "POST", base+"/reports/echo/", body, asGoogle); res.StatusCode != want {
				t.Errorf("%d bytes chunked=%v: HTTP %d", size, chunked, res.StatusCode)
			}
		}
	}
	if res, _ := call(t, "GET", base+"/reports/slow", nil, asGoogle); res.StatusCode != 504 {
		t.Error("slow app:", res.StatusCode)
	}
	up := g.policy.Upstreams["wiki"]
	up.URL = "http://127.0.0.1:1"
	g.policy.Upstreams["wiki"] = up
	if res, _ := call(t, "GET", base+"/", nil, asEntra); res.StatusCode != 502 {
		t.Error("loopback upstream:", res.StatusCode)
	}
}

func TestRelocate(t *testing.T) {
	target, _ := url.Parse("http://wiki:8080")
	public, _ := url.Parse("https://apps.example")
	for raw, want := range map[string]string{
		"/login?next=/a":           "/wiki/login?next=/a",
		"/wiki/login":              "/wiki/login",
		"http://wiki:8080/x#y":     "https://apps.example/wiki/x#y",
		"http://apps.example/x":    "https://apps.example/wiki/x",
		"next":                     "next",
		"https://elsewhere.test/x": "https://elsewhere.test/x",
		"//elsewhere.test/x":       "//elsewhere.test/x",
	} {
		if got := relocate(raw, app{Path: "/wiki/"}, target, public); got != want {
			t.Errorf("%s: %s, want %s", raw, got, want)
		}
	}
	if got, _ := recookie("s=1; Path=/; Domain=.example; SameSite=Lax", app{Host: "wiki.example"}, true); got != "s=1; SameSite=Lax; Path=/; Secure" {
		t.Error(got)
	}
}

// TestDialGuard proves that the check applies to the resolved address, not just to the name.
func TestDialGuard(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	hit := make(chan struct{}, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			hit <- struct{}{}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	g := testGate(t, testPolicy(t), nil)
	_, transport := g.dial("x", upstream{URL: "http://localhost:" + port})
	r, _ := http.NewRequest("GET", "http://localhost:"+port, nil)
	if _, err := transport.RoundTrip(r); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatal("dialed a loopback address:", err)
	}
	select {
	case <-hit:
		t.Fatal("connection was opened")
	default:
	}
}

func TestStreaming(t *testing.T) {
	_, _, base := startSite(t)
	r, _ := http.NewRequest("GET", base+"/reports/stream", nil)
	asGoogle(r.Header)
	start := time.Now()
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	line, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil || line != "data: 1\n" || time.Since(start) > 350*time.Millisecond {
		t.Fatal("first event was buffered:", line, err, time.Since(start))
	}
}

func openSocket(t *testing.T, base, origin string) (*bufio.Reader, net.Conn, int) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	h := http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-Websocket-Key": {base64.StdEncoding.EncodeToString([]byte(rand.Text()[:16]))}, "X-User": {"impostor"}}
	if origin != "" {
		h.Set("Origin", origin)
	}
	asGoogle(h)
	fmt.Fprint(conn, "GET /reports/socket HTTP/1.1\r\nHost: x\r\n")
	h.Write(conn)
	fmt.Fprint(conn, "\r\n")
	r := bufio.NewReader(conn)
	res, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r, conn, res.StatusCode
}

func TestWebSocket(t *testing.T) {
	g, _, base := startSite(t)
	for _, origin := range []string{"", "null", "http://evil.example", "http://127.0.0.1:18081"} {
		if _, _, status := openSocket(t, base, origin); status != 403 {
			t.Errorf("origin %q: HTTP %d", origin, status)
		}
	}
	r, conn, status := openSocket(t, base, "http://127.0.0.1:18080")
	if status != 101 {
		t.Fatal(status)
	}
	read := func(want string) {
		t.Helper()
		b := make([]byte, 2+len(want))
		if _, err := io.ReadFull(r, b); err != nil || string(b[2:]) != want {
			t.Fatalf("%q %v", b, err)
		}
	}
	read("account=local-17")
	conn.Write([]byte{0x81, 0x82, 1, 2, 3, 4, 'h' ^ 1, 'i' ^ 2})
	read("hi")
	// Removing the account link also ends connections that are already open.
	if _, err := g.links.commit(change{Op: "unlink", By: "test", Reason: "left", Realm: "desk", ID: identity{"http://127.0.0.1:18080", "g17"}, Expect: "local-17"}); err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := r.ReadByte(); err == nil || os.IsTimeout(err) {
		t.Fatal("open socket survived an unlink:", err)
	}
}

func TestProvision(t *testing.T) {
	g, _, base := startSite(t)
	results := make(chan string, 8)
	for range 8 {
		go func() {
			r, _ := http.NewRequest("GET", base+"/", nil)
			asEntra(r.Header)
			res, err := http.DefaultClient.Do(r)
			if err != nil {
				results <- err.Error()
				return
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			results <- string(b)
		}()
	}
	want := "account=u-" + reference("wiki", identity{"http://127.0.0.1:18081", labTenant + "/" + labObject})
	for range 8 {
		if body := <-results; !strings.Contains(body, want) {
			t.Fatal(body)
		}
	}
	if log, _ := g.links.history(); len(log) != 2 {
		t.Fatal("parallel first requests created", len(log)-1, "accounts")
	}
}
