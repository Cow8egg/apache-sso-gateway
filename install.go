package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// A generation is an immutable directory holding the rendered Apache file and
// the catalog it came from. The live symlink selects one, so Apache and the
// boundary always switch together and rollback is the same rename in reverse.
type installer struct {
	run      string // tmpfs: generations, sockets, secrets
	state    string // durable: accepted catalog and account journal
	web      webserver
	patience time.Duration
}

// webserver separates the update protocol from the real Apache process.
type webserver interface {
	syntax(ctx context.Context, file string) error
	reload() error
	// serving returns the generation that answers new connections.
	serving(ctx context.Context) string
}

func generation(c *catalog, p *policy) (id, config string, document []byte, err error) {
	document, err = json.Marshal(c, jsontext.WithIndent("  "), json.Deterministic(true))
	if err != nil {
		return
	}
	sum := sha256.Sum256(append([]byte(render(c, p, "")), document...))
	id = hex.EncodeToString(sum[:8])
	return id, render(c, p, id), document, nil
}

func (s *installer) live() string { return filepath.Join(s.run, "live") }

func (s *installer) current() (string, error) {
	target, err := os.Readlink(s.live())
	if err != nil {
		return "", errors.New("updates require a running gateway")
	}
	return filepath.Base(target), nil
}

func (s *installer) point(link, id string) error {
	next := filepath.Join(s.run, link+".next")
	os.Remove(next)
	if err := os.Symlink(filepath.Join("gen", id), next); err != nil {
		return err
	}
	return os.Rename(next, filepath.Join(s.run, link))
}

type mode int

const (
	preview mode = iota
	apply
	initial
)

func (s *installer) lock() (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(s.run, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another update in progress")
	}
	return f, nil
}

// install checks a candidate, prints the diff and, unless previewing, makes it
// live. It reports success only after new connections see the new generation.
func (s *installer) install(c *catalog, p *policy, how mode, out io.Writer) error {
	lock, err := s.lock()
	if err != nil {
		return err
	}
	defer lock.Close()
	id, config, document, err := generation(c, p)
	if err != nil {
		return err
	}
	old := ""
	if how != initial {
		if old, err = s.current(); err != nil {
			return err
		}
	}
	folder := filepath.Join(s.run, "gen", id)
	if err = os.MkdirAll(folder, 0700); err != nil {
		return err
	}
	kept := false
	defer func() {
		if !kept && id != old {
			if previous, _ := os.Readlink(filepath.Join(s.run, "previous")); filepath.Base(previous) != id {
				os.RemoveAll(folder)
			}
		}
	}()
	file := filepath.Join(folder, "apache.conf")
	if err = os.WriteFile(file, []byte(config), 0600); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(folder, "catalog.json"), append(document, '\n'), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err = s.web.syntax(ctx, file); err != nil {
		return errors.New("apache2 -t failed, active configuration retained")
	}
	if how == initial {
		kept = true
		return s.point("live", id)
	}
	diff := exec.CommandContext(ctx, "diff", "-U0", "--label", "live "+old, "--label", "next "+id,
		filepath.Join(s.run, "gen", old, "apache.conf"), file)
	diff.Stdout = out
	if err = diff.Run(); err != nil && (diff.ProcessState == nil || diff.ProcessState.ExitCode() != 1) {
		return errors.New("diff failed, active configuration retained")
	}
	if how == preview || id == old {
		return nil
	}
	if err = s.point("live", id); err != nil {
		return err
	}
	if err = s.web.reload(); err == nil {
		err = s.await(id)
	}
	if err != nil {
		return s.restore(old, err)
	}
	kept = true
	if err = s.persist(document); err != nil {
		return s.restore(old, fmt.Errorf("could not save the accepted catalog: %w", err))
	}
	stale, _ := os.Readlink(filepath.Join(s.run, "previous"))
	if err = s.point("previous", old); err != nil {
		return err
	}
	if stale = filepath.Base(stale); stale != "." && stale != id && stale != old {
		os.RemoveAll(filepath.Join(s.run, "gen", stale))
	}
	return nil
}

func (s *installer) persist(document []byte) error {
	next := filepath.Join(s.state, "catalog.next")
	f, err := os.OpenFile(next, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(bytes.Clone(document), '\n'))
	err = errors.Join(err, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(next, filepath.Join(s.state, "catalog.json"))
}

// restore returns the old generation to service after a failed reload.
func (s *installer) restore(old string, cause error) error {
	if err := s.point("live", old); err != nil {
		return fmt.Errorf("%w. Restore also failed: %v. Recreate the gateway", cause, err)
	}
	if s.web.reload() == nil && s.await(old) == nil {
		return fmt.Errorf("%w. Previous configuration restored and serving", cause)
	}
	return fmt.Errorf("%w. Previous configuration restored on disk, Apache is not answering yet", cause)
}

// await wants several consecutive fresh connections, because workers of the
// old generation can still accept for a moment during a graceful reload.
func (s *installer) await(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.patience)
	defer cancel()
	for streak := 0; ctx.Err() == nil; {
		if s.web.serving(ctx) == id {
			if streak++; streak == 5 {
				return nil
			}
			continue
		}
		streak = 0
		select {
		case <-ctx.Done():
		case <-time.After(20 * time.Millisecond):
		}
	}
	return fmt.Errorf("reload not confirmed within %v", s.patience)
}

// apache is the real server. The pid file is written by Apache itself.
type apache struct{ run string }

func (a apache) syntax(ctx context.Context, file string) error {
	return exec.CommandContext(ctx, "apache2", "-t", "-f", file).Run()
}
func (a apache) reload() error {
	raw, err := os.ReadFile(filepath.Join(a.run, "httpd.pid"))
	if err != nil {
		return errors.New("Apache is not running")
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n < 2 {
		return errors.New("invalid Apache process")
	}
	if err = syscall.Kill(n, syscall.SIGUSR1); err != nil {
		return errors.New("reload signal failed")
	}
	return nil
}
func (a apache) serving(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+strconv.Itoa(controlPort)+"/", nil)
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil}}
	res, err := client.Do(req)
	if err != nil {
		return ""
	}
	res.Body.Close()
	return res.Header.Get("X-Gateway-Generation")
}

// supervise restarts Apache with whatever generation is live. An update that
// kills the server therefore ends with the restored configuration serving.
func (s *installer) supervise() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var recent []time.Time
	for {
		os.Remove(filepath.Join(s.run, "httpd.pid"))
		cmd := exec.Command("apache2", "-DFOREGROUND", "-f", filepath.Join(s.live(), "apache.conf"))
		cmd.Stderr = os.Stderr
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			return errors.New("Apache did not start")
		}
		group := -cmd.Process.Pid
		done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				syscall.Kill(cmd.Process.Pid, syscall.SIGTERM)
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					syscall.Kill(group, syscall.SIGKILL)
				}
			case <-done:
			}
		}()
		cmd.Wait()
		close(done)
		// Orphaned workers would keep the ports.
		syscall.Kill(group, syscall.SIGKILL)
		for {
			if n, err := syscall.Wait4(group, nil, 0, nil); n <= 0 && err != syscall.EINTR {
				break
			}
		}
		if ctx.Err() != nil {
			return nil
		}
		now := time.Now()
		recent = append(recent, now)
		if len(recent) > 5 {
			recent = recent[1:]
			if now.Sub(recent[0]) < time.Minute {
				return errors.New("Apache keeps failing, check port availability and mounted secrets")
			}
		}
		fmt.Fprintln(os.Stderr, "Apache exited, restarting the live configuration")
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(300 * time.Millisecond):
		}
	}
}
