package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadTimeout: 6 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 32 << 10}
}

func socket(name string, h http.Handler) error {
	l, err := net.Listen("unix", dir+name)
	if err != nil {
		return err
	}
	go func() {
		if server(h).Serve(l) != nil {
			os.Exit(1)
		}
	}()
	return nil
}

func apps() error {
	for _, app := range []string{"orders", "reports"} {
		if err := socket(app+".origin", legacy(app)); err != nil {
			return err
		}
		if err := socket(app+".sock", boundary(app)); err != nil {
			return err
		}
	}
	return nil
}

func legacy(app string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "%s | account=%s | %s", app, r.Header.Get("X-User"), map[string]string{"orders": "3 orders ready", "reports": "Quarterly report"}[app])
	}
}

// The socket fixes the provider and tenant policy, so only its stable ID
// participates in mapping. The origin receives a fresh request.
func boundary(app string) http.HandlerFunc {
	client := originClient(app)
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Values("X-Gateway-Subject")
		if len(id) != 1 {
			w.WriteHeader(403)
			return
		}
		account := ""
		switch {
		case app == "reports" && id[0] == "g17":
			account = "local-17"
		case app == "orders" && id[0] == "object-8":
			account = "local-92"
			if _, err := os.Stat(dir + "mapped"); err == nil {
				account = "local-17"
			}
		}
		if account == "" {
			http.Error(w, "No account mapping", 403)
			return
		}
		relay(client, w, r, account)
	}
}

func originClient(app string) *http.Client {
	return &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{DisableCompression: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", dir+app+".origin")
	}}}
}
func relay(client *http.Client, w http.ResponseWriter, r *http.Request, account string) {
	if r.Method != "GET" || r.URL.Path != "/" {
		w.WriteHeader(404)
		return
	}
	req, _ := http.NewRequestWithContext(r.Context(), "GET", "http://legacy/", nil)
	req.Header.Set("X-User", account)
	resp, err := client.Do(req)
	if err != nil {
		w.WriteHeader(502)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, io.LimitReader(resp.Body, 65536))
}
