package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Synthetic directory data. None of these identifiers exist anywhere else.
const (
	labTenant   = "aaaaaaaa-0000-4000-8000-00000000000a"
	otherTenant = "bbbbbbbb-0000-4000-8000-00000000000b"
	labObject   = "00000000-0000-4000-8000-000000000008"
	labGroup    = "cccccccc-0000-4000-8000-00000000000c"
)

func ports(raw string) (int, error) {
	if raw == "" {
		return 18080, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1024 || n > 65534 || strconv.Itoa(n) != raw || n == controlPort || n+1 == controlPort {
		return 0, errors.New("LAB_PORT must be 1024 through 65534 and leave " + strconv.Itoa(controlPort) + " free")
	}
	return n, nil
}

// labPolicy plays the operator. Gitea is an unmodified third-party app on
// the container network. TRY_* adds one upstream chosen by the reader.
func labPolicy(port int, env func(string) string) (*policy, error) {
	p := &policy{
		Providers: map[string]*provider{
			"google": {Kind: "google", PublicURL: fmt.Sprintf("http://127.0.0.1:%d", port), HostSuffix: ".google.localhost", Listen: port, ClientID: "desk", Domains: []string{"studio.example"}, synthetic: true},
			"entra":  {Kind: "entra", PublicURL: fmt.Sprintf("http://127.0.0.1:%d", port+1), HostSuffix: ".entra.localhost", Listen: port + 1, ClientID: "desk", Tenant: labTenant, synthetic: true},
		},
		Upstreams: map[string]upstream{
			"reports": {URL: "unix:/tmp/sso/reports.origin", Provider: "google", IdentityHeader: "X-User", Accounts: "desk"},
			"orders":  {URL: "unix:/tmp/sso/orders.origin", Provider: "entra", IdentityHeader: "X-User", Accounts: "desk"},
			"gitea":   {URL: "http://gitea:3000", Provider: "entra", IdentityHeader: "X-WEBAUTH-USER", Accounts: "gitea", Groups: []string{labGroup}},
		},
		Limits: limits{BodyMB: 2, ResponseS: 5, StreamMinutes: 2},
	}
	if u := env("TRY_URL"); u != "" {
		p.Upstreams["mine"] = upstream{URL: u, Provider: "entra", IdentityHeader: env("TRY_HEADER"), Accounts: "mine"}
	}
	return p, p.check()
}

func lab() error {
	port, err := ports(os.Getenv("LAB_PORT"))
	if err != nil {
		return err
	}
	p, err := labPolicy(port, os.Getenv)
	if err != nil {
		return err
	}
	c := &catalog{Apps: []app{{Name: "reports", Provider: "google", Upstream: "reports", Path: "/reports/", Require: require{Domain: "studio.example"}}}}
	if os.Getenv("TRY_URL") != "" {
		c.Apps = append(c.Apps, app{Name: "mine", Provider: "entra", Upstream: "mine", Host: "mine.entra.localhost", Require: require{Tenant: labTenant}})
	}
	if err := c.check(p); err != nil {
		return err
	}
	if _, err := os.Stat(stateDir + "catalog.json"); err == nil {
		if c, err = startCatalog(p, ""); err != nil {
			return err
		}
	}
	if err := prepare(p, func(string) (string, error) { return "synthetic-lab-value", nil }); err != nil {
		return err
	}
	if err := os.WriteFile(dir+"synthetic", nil, 0600); err != nil {
		return err
	}
	registered := watch(dir+"live", p)
	for _, pr := range p.Providers {
		if err := startIssuer(pr, registered); err != nil {
			return err
		}
	}
	for _, name := range []string{"orders", "reports"} {
		if err := socket(name+".origin", legacy(name)); err != nil {
			return err
		}
	}
	if err := seed(p); err != nil {
		return err
	}
	return start(p, c)
}

// seed links the two accounts that existed before single sign-on.
func seed(p *policy) error {
	j := openJournal(stateDir)
	if log, err := j.history(); err != nil || len(log) > 0 {
		return err
	}
	_, err := j.commit(change{Op: "link", By: "lab", Reason: "initial import", Realm: "desk", ID: identity{p.Providers["google"].issuer(), "g17"}, Account: "local-17"})
	if err == nil {
		_, err = j.commit(change{Op: "link", By: "lab", Reason: "initial import", Realm: "desk", ID: identity{p.Providers["entra"].issuer(), labTenant + "/" + labObject}, Account: "local-92"})
	}
	return err
}

// legacy imitates an old CGI-style app. It trusts HTTP_X_USER, keeps its own
// cookie, answers form posts with redirects, streams and speaks WebSocket.
func legacy(name string) http.Handler {
	title := map[string]string{"orders": "3 orders ready", "reports": "Quarterly report"}[name]
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		saved := ""
		if c, err := r.Cookie("saved"); err == nil && len(c.Value) < 40 && opaqueID.MatchString(c.Value) {
			saved = " | saved=" + c.Value
		}
		fmt.Fprintf(w, `<!doctype html><title>%[1]s</title><p>%[1]s | account=%[2]s | %[3]s%[4]s</p>
<form method="post" action="save?from=form"><input name="note" value="hello"><button>Save</button></form>`, name, cgi(r)["HTTP_X_USER"], title, saved)
	})
	mux.HandleFunc("POST /save", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.URL.Query().Get("from") != "form" {
			w.WriteHeader(400)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "saved", Value: r.PostForm.Get("note"), Path: "/", Domain: "example.org", HttpOnly: true})
		http.SetCookie(w, &http.Cookie{Name: cookieMark + "session_google", Value: "fixated", Path: "/"})
		w.Header().Set("Location", "/")
		w.WriteHeader(303)
	})
	mux.HandleFunc("/echo/", func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		json.MarshalWrite(w, map[string]any{"method": r.Method, "path": r.URL.Path, "query": r.URL.RawQuery, "host": r.Host, "bytes": n, "cgi": cgi(r)}, json.Deterministic(true))
	})
	mux.HandleFunc("GET /stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := 1; i <= 3; i++ {
			fmt.Fprintf(w, "data: %d\n\n", i)
			http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(400 * time.Millisecond):
			}
		}
	})
	mux.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(20 * time.Second):
		}
	})
	mux.HandleFunc("GET /socket", echoSocket)
	return mux
}

// cgi builds the variables a CGI, WSGI or PHP app sees. Colliding header
// names are joined, so that a leaked variant shows up in the account.
func cgi(r *http.Request) map[string]string {
	vars := map[string]string{}
	for name, values := range r.Header {
		key := []byte("HTTP_" + strings.ToUpper(name))
		for i, c := range key {
			if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
				key[i] = '_'
			}
		}
		vars[string(key)] = strings.Join(append([]string{vars[string(key)]}, values...), "")
	}
	return vars
}

// echoSocket is a minimal RFC 6455 server for short unfragmented text frames.
func echoSocket(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		w.WriteHeader(426)
		return
	}
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	reply := func(text string) error {
		if len(text) > 125 {
			text = text[:125]
		}
		rw.Write([]byte{0x81, byte(len(text))})
		rw.WriteString(text)
		return rw.Flush()
	}
	if reply("account="+r.Header.Get("X-User")) != nil {
		return
	}
	for {
		text, err := readFrame(rw.Reader)
		if err != nil || reply(text) != nil {
			return
		}
	}
}

func readFrame(r *bufio.Reader) (string, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", err
	}
	n := int(head[1] & 0x7f)
	if head[0] != 0x81 || head[1]&0x80 == 0 {
		return "", io.EOF
	}
	if n == 126 {
		var wide [2]byte
		if _, err := io.ReadFull(r, wide[:]); err != nil {
			return "", err
		}
		n = int(binary.BigEndian.Uint16(wide[:]))
	} else if n == 127 {
		return "", io.EOF
	}
	body := make([]byte, 4+n)
	if _, err := io.ReadFull(r, body); err != nil {
		return "", err
	}
	for i := range n {
		body[4+i] ^= body[i%4]
	}
	return string(body[4:]), nil
}
