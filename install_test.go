package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeServer follows the live symlink on reload, as Apache does.
type fakeServer struct {
	run     string
	on      string
	reloads int
	syntaxE error
	// broken decides what reload number n does: nil works normally.
	broken func(n int) (ignored bool, err error)
}

func (f *fakeServer) syntax(context.Context, string) error { return f.syntaxE }
func (f *fakeServer) reload() error {
	f.reloads++
	if f.broken != nil {
		if ignored, err := f.broken(f.reloads); ignored || err != nil {
			return err
		}
	}
	target, err := os.Readlink(filepath.Join(f.run, "live"))
	f.on = filepath.Base(target)
	return err
}
func (f *fakeServer) serving(context.Context) string { return f.on }

func TestInstall(t *testing.T) {
	p := testPolicy(t)
	read := func(rows ...string) *catalog {
		c, err := readCatalog(strings.NewReader(document(rows...)), p)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	one, two := read(reportsRow), read(reportsRow, ordersRow)
	setup := func(t *testing.T) (*installer, *fakeServer, func() string) {
		f := &fakeServer{run: t.TempDir()}
		i := &installer{run: f.run, state: t.TempDir(), web: f, patience: 150 * time.Millisecond}
		if err := i.install(one, p, initial, nil); err != nil {
			t.Fatal(err)
		}
		f.reload()
		f.reloads = 0
		return i, f, func() string {
			id, _ := i.current()
			b, err := os.ReadFile(filepath.Join(i.run, "live", "apache.conf"))
			if err != nil || !bytes.Contains(b, []byte(id)) {
				t.Fatal("live configuration unreadable", err)
			}
			if f.on != id {
				t.Fatalf("serving %s but live is %s", f.on, id)
			}
			return id
		}
	}
	t.Run("preview then apply then rollback", func(t *testing.T) {
		i, f, live := setup(t)
		before := live()
		var out bytes.Buffer
		if err := i.install(two, p, preview, &out); err != nil || live() != before || f.reloads != 0 {
			t.Fatal("preview changed something", err)
		}
		if !strings.Contains(out.String(), "+<Location /orders/>") {
			t.Fatal("no diff:", out.String())
		}
		if err := i.install(two, p, apply, &out); err != nil || live() == before {
			t.Fatal("not applied", err)
		}
		if b, _ := os.ReadFile(filepath.Join(i.state, "catalog.json")); !bytes.Contains(b, []byte("orders")) {
			t.Fatal("accepted catalog not saved")
		}
		if err := i.install(one, p, apply, &out); err != nil || live() != before {
			t.Fatal("rollback failed", err)
		}
	})
	for name, broken := range map[string]func(int) (bool, error){
		"signal fails": func(n int) (bool, error) {
			return false, map[bool]error{true: errors.New("reload signal failed")}[n == 1]
		},
		"signal is ignored":   func(n int) (bool, error) { return n == 1, nil },
		"server stays silent": func(n int) (bool, error) { return true, nil },
	} {
		t.Run(name, func(t *testing.T) {
			i, f, live := setup(t)
			before := live()
			f.broken = broken
			err := i.install(two, p, apply, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), "Previous configuration restored") {
				t.Fatal("failure not reported:", err)
			}
			if live() != before {
				t.Fatal("not rolled back")
			}
			if _, err := os.Stat(filepath.Join(i.state, "catalog.json")); err == nil {
				t.Fatal("failed catalog was saved for the next restart")
			}
			// The failed update must not block the next one.
			f.broken = nil
			if err := i.install(two, p, apply, &bytes.Buffer{}); err != nil || live() == before {
				t.Fatal(err)
			}
		})
	}
	t.Run("syntax check fails", func(t *testing.T) {
		i, f, live := setup(t)
		before := live()
		f.syntaxE = errors.New("syntax")
		if err := i.install(two, p, apply, &bytes.Buffer{}); err == nil || live() != before || f.reloads != 0 {
			t.Fatal("active configuration touched", err)
		}
	})
	t.Run("parallel update", func(t *testing.T) {
		i, _, _ := setup(t)
		lock, err := i.lock()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err := i.install(two, p, apply, &bytes.Buffer{}); err == nil {
			t.Fatal("two updates at once")
		}
	})
}
