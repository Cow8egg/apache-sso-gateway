package main

import (
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

var secretText = regexp.MustCompile(`^[A-Za-z0-9._~-]{12,512}$`)

// prepare creates the runtime directory. It must not exist: a leftover one
// would mean two gateways share sockets.
func prepare(p *policy, secret func(name string) (string, error)) error {
	for _, d := range []string{dir, dir + "public", dir + "gen", dir + "cache"} {
		if err := os.Mkdir(d, 0700); err != nil {
			return err
		}
	}
	if err := os.WriteFile(dir+"public/signed-out", []byte("Session closed"), 0600); err != nil {
		return err
	}
	b, err := json.Marshal(p, json.Deterministic(true))
	if err != nil {
		return err
	}
	if err := os.WriteFile(dir+"policy.json", b, 0600); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(p.Providers)) {
		s, err := secret(name)
		if err != nil {
			return err
		}
		if !secretText.MatchString(s) {
			return fmt.Errorf("secret for %s must be 12-512 letters, digits or ._~-", name)
		}
		if err := os.WriteFile(dir+name+".secret", fmt.Appendf(nil, "OIDCClientSecret %s\nOIDCCryptoPassphrase %s\n", s, rand.Text()), 0600); err != nil {
			return err
		}
	}
	return nil
}

func mountedSecret(name string) (string, error) {
	raw, err := os.ReadFile(secretDir + name + "-secret")
	if err != nil {
		return "", fmt.Errorf("mount %s%s-secret read-only", secretDir, name)
	}
	return strings.TrimSuffix(string(raw), "\n"), nil
}

// startCatalog prefers the last catalog that was applied and confirmed.
func startCatalog(p *policy, mounted string) (*catalog, error) {
	for _, file := range []string{stateDir + "catalog.json", mounted} {
		f, err := os.Open(file)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		defer f.Close()
		c, err := readCatalog(f, p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		return c, nil
	}
	return nil, errors.New("no catalog found in " + stateDir + " or " + configDir)
}

func newGate(p *policy, i *installer) *gate {
	return &gate{policy: p, links: openJournal(stateDir), waiting: &waiting{file: dir + "pending.json"}, active: watch(i.live(), p),
		recheck: 2 * time.Second, audit: slog.New(slog.NewJSONHandler(os.Stdout, nil))}
}

func serve() error {
	p, err := readPolicy(configDir + "policy.json")
	if err != nil {
		return err
	}
	c, err := startCatalog(p, configDir+"catalog.json")
	if err != nil {
		return err
	}
	if err := prepare(p, mountedSecret); err != nil {
		return err
	}
	return start(p, c)
}

func start(p *policy, c *catalog) error {
	i := newInstaller()
	g := newGate(p, i)
	if _, err := g.links.history(); err != nil {
		return err
	}
	if err := i.install(c, p, initial, io.Discard); err != nil {
		return err
	}
	if err := socket("boundary.sock", g); err != nil {
		return err
	}
	return i.supervise()
}

// check needs no network, no credentials and no running gateway.
func check(out io.Writer) error {
	p, err := readPolicy(configDir + "policy.json")
	if err != nil {
		return err
	}
	f, err := os.Open(configDir + "catalog.json")
	if err != nil {
		return err
	}
	defer f.Close()
	c, err := readCatalog(f, p)
	if err != nil {
		return err
	}
	if err := prepare(p, func(string) (string, error) { return rand.Text(), nil }); err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := newInstaller().install(c, p, initial, io.Discard); err != nil {
		return err
	}
	for _, a := range c.Apps {
		pr := p.Providers[a.Provider]
		fmt.Fprintf(out, "%s: %s%s via %s to %s, callback %s\n", a.Name, a.origin(pr), a.root(), a.Provider, p.Upstreams[a.Upstream].URL, a.origin(pr)+callbackPath)
	}
	fmt.Fprintf(out, "OK: %d apps, Apache accepts the generated configuration\n", len(c.Apps))
	return nil
}

// server has no write or total read timeout: uploads and streams are bounded by
// Apache's rate checks, the body limit and the stream limit in gate.
func server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 6 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10}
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
