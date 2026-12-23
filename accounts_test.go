package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func mustLink(t testing.TB, j *journal, realm string, id identity, user string) event {
	t.Helper()
	e, err := j.commit(change{Op: "link", By: "test", Reason: "test", Realm: realm, ID: id, Account: user})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAccounts(t *testing.T) {
	folder := t.TempDir()
	j := openJournal(folder)
	google, entra := identity{"https://g", "17"}, identity{"https://e", "t/8"}
	mustLink(t, j, "desk", google, "local-17")
	mustLink(t, j, "desk", entra, "local-92")
	try := func(c change) error {
		c.By, c.Reason, c.Realm = "test", "test", "desk"
		_, err := j.commit(c)
		return err
	}
	is := func(id identity, want string) {
		t.Helper()
		// A second reader stands for another process or a restart.
		for _, reader := range []*journal{j, openJournal(folder)} {
			if got, err := reader.account("desk", id); err != nil || got != want {
				t.Fatalf("account %q (%v), want %q", got, err, want)
			}
		}
	}
	for what, c := range map[string]change{
		"silent merge":         {ID: entra, Account: "local-17", Expect: "local-92"},
		"silent merge by case": {ID: entra, Account: "LOCAL-17", Expect: "local-92"},
		"overwrite":            {ID: entra, Account: "local-5"},
		"stale expectation":    {ID: entra, Account: "local-5", Expect: "local-3"},
		"unlink other account": {ID: entra, Expect: "local-17"},
		"no change":            {ID: entra, Account: "local-92", Expect: "local-92"},
	} {
		if err := try(c); !errors.Is(err, errConflict) {
			t.Errorf("%s: %v", what, err)
		}
	}
	is(entra, "local-92")
	if err := try(change{ID: entra, Account: "local-17", Expect: "local-92", Share: true}); err != nil {
		t.Fatal(err)
	}
	is(entra, "local-17")
	is(google, "local-17")
	if err := try(change{Op: "revert", Reverts: 3}); err != nil {
		t.Fatal(err)
	}
	is(entra, "local-92")
	if err := try(change{Op: "revert", Reverts: 3}); !errors.Is(err, errConflict) {
		t.Fatal("reverted twice", err)
	}
	// Reverting an unlink must not hand back an account that moved on.
	if err := try(change{ID: google, Expect: "local-17"}); err != nil {
		t.Fatal(err)
	}
	mustLink(t, j, "desk", identity{"https://g", "18"}, "local-17")
	if err := try(change{Op: "revert", Reverts: 5}); !errors.Is(err, errConflict) {
		t.Fatal("revert merged two people", err)
	}
	// The same subject under another issuer or realm is somebody else.
	is(identity{"https://other", "18"}, "")
	if got, _ := j.account("wiki", identity{"https://g", "18"}); got != "" {
		t.Fatal("realms leaked")
	}
	for _, bad := range []change{{By: "", Reason: "test"}, {By: "test", Reason: ""}, {By: "a\nb", Reason: "test"}} {
		bad.Realm, bad.ID, bad.Account = "desk", identity{"https://g", "99"}, "x"
		if _, err := j.commit(bad); err == nil {
			t.Fatal("unaudited change accepted")
		}
	}
	log, err := j.history()
	if err != nil || len(log) != 6 {
		t.Fatal(len(log), err)
	}
}

func TestJournalDamage(t *testing.T) {
	folder := t.TempDir()
	file := filepath.Join(folder, "accounts.jsonl")
	j := openJournal(folder)
	for i := range 3 {
		mustLink(t, j, "desk", identity{"https://g", fmt.Sprint(i)}, fmt.Sprint("local-", i))
	}
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(good, []byte("\n"))
	for what, damaged := range map[string][]byte{
		"edited":    bytes.Replace(good, []byte("local-1"), []byte("local-7"), 1),
		"removed":   bytes.Join([][]byte{lines[0], lines[2]}, nil),
		"reordered": bytes.Join([][]byte{lines[1], lines[0], lines[2]}, nil),
		"garbage":   append(bytes.Clone(good), "{}\n"...),
	} {
		if err := os.WriteFile(file, damaged, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := openJournal(folder).account("desk", identity{"https://g", "0"}); !errors.Is(err, errCorrupt) {
			t.Errorf("%s journal accepted", what)
		}
	}
	// A crash in the middle of a write leaves an incomplete last line.
	if err := os.WriteFile(file, append(bytes.Clone(good), `{"seq":4,"ti`...), 0600); err != nil {
		t.Fatal(err)
	}
	j = openJournal(folder)
	if got, err := j.account("desk", identity{"https://g", "2"}); err != nil || got != "local-2" {
		t.Fatal(got, err)
	}
	mustLink(t, j, "desk", identity{"https://g", "3"}, "local-3")
	if log, err := openJournal(folder).history(); err != nil || len(log) != 4 {
		t.Fatal("no recovery after a torn write", err)
	}
	// A journal that vanishes under a running gateway is not an empty one.
	os.Remove(file)
	if _, err := j.account("desk", identity{"https://g", "2"}); !errors.Is(err, errCorrupt) {
		t.Fatal("lost journal treated as empty")
	}
}

// TestConcurrentLinks races goroutines with separate handles and separate
// processes for the same identity and for the same account.
func TestConcurrentLinks(t *testing.T) {
	if folder := os.Getenv("JOURNAL_WORKER"); folder != "" {
		j := openJournal(folder)
		for i := range 25 {
			c := change{Op: "link", By: "worker", Reason: "race", Realm: "desk", ID: identity{"https://g", fmt.Sprint(i)}, Account: fmt.Sprint(os.Getenv("WORKER"), "-", i)}
			if _, err := j.commit(c); err == nil {
				fmt.Println("won")
			} else if !errors.Is(err, errConflict) {
				t.Fatal(err)
			}
		}
		return
	}
	folder := t.TempDir()
	var wins atomic.Int32
	var group sync.WaitGroup
	for n := range 4 {
		group.Go(func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestConcurrentLinks$", "-test.v")
			cmd.Env = append(os.Environ(), "JOURNAL_WORKER="+folder, fmt.Sprint("WORKER=p", n))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Errorf("%s", out)
			}
			wins.Add(int32(strings.Count(string(out), "won\n")))
		})
	}
	for n := range 8 {
		group.Go(func() {
			j := openJournal(folder)
			for i := range 25 {
				_, err := j.commit(change{Op: "link", By: "test", Reason: "race", Realm: "desk", ID: identity{"https://e", fmt.Sprint(n, "/", i)}, Account: fmt.Sprint("taken-", i)})
				if err == nil {
					wins.Add(1)
				} else if !errors.Is(err, errConflict) {
					t.Error(err)
				}
			}
		})
	}
	group.Wait()
	log, err := openJournal(folder).history()
	if err != nil {
		t.Fatal(err)
	}
	if wins.Load() != 50 || len(log) != 50 {
		t.Fatalf("%d winners and %d journal lines, want 50 each", wins.Load(), len(log))
	}
	holders := map[string]int{}
	for _, e := range log {
		if holders[e.After]++; holders[e.After] > 1 {
			t.Fatal("account linked twice", e.After)
		}
	}
}
