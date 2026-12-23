package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// identity is the only key for an account. Neither an email address nor a
// display name reaches this file, so neither can ever be matched on.
type identity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"` // Google and IAP: sub. Entra: tid/oid.
}

// event is one line of the journal. Hash covers the line and the previous
// hash, so an edited, reordered or removed line breaks the chain. Someone who can
// rewrite the whole file can also recompute it: anchor the head hash elsewhere.
type event struct {
	Seq      int       `json:"seq"`
	Time     time.Time `json:"time"`
	Op       string    `json:"op"`
	By       string    `json:"by"`
	Reason   string    `json:"reason"`
	Realm    string    `json:"accounts"`
	Issuer   string    `json:"issuer"`
	Subject  string    `json:"subject"`
	Before   string    `json:"before"`
	After    string    `json:"after"`
	Reverts  int       `json:"reverts,omitzero"`
	Shared   bool      `json:"shared,omitzero"`
	Previous string    `json:"previous"`
	Hash     string    `json:"hash"`
}

func (e event) digest() string {
	e.Hash = ""
	b, _ := json.Marshal(e, json.Deterministic(true))
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var (
	account = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)
	subject = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,300}$`)
	note    = regexp.MustCompile(`^[ -~]{1,200}$`)

	errConflict = errors.New("conflict")
	errCorrupt  = errors.New("account journal is damaged, refusing to use it")
)

// journal is an append-only file. Readers take no lock: they consume whole
// lines only. Writers hold an exclusive file lock across read, check and append,
// which makes every change a compare-and-swap across processes.
type journal struct {
	file string
	mu   sync.Mutex
	info os.FileInfo
	at   int64
	log  []event
	now  map[string]map[identity]string
}

func openJournal(folder string) *journal {
	return &journal{file: filepath.Join(folder, "accounts.jsonl")}
}

func (j *journal) reset() {
	j.info, j.at, j.log, j.now = nil, 0, nil, map[string]map[identity]string{}
}

// refresh reads lines added since the last call. Callers hold j.mu.
func (j *journal) refresh() error {
	info, err := os.Stat(j.file)
	if errors.Is(err, os.ErrNotExist) {
		if j.at > 0 {
			return errCorrupt
		}
		j.reset()
		return nil
	}
	if err != nil {
		return err
	}
	if j.info == nil || !os.SameFile(j.info, info) || info.Size() < j.at {
		if j.at > 0 && info.Size() < j.at {
			return errCorrupt
		}
		j.reset()
	} else if info.Size() == j.info.Size() && info.ModTime().Equal(j.info.ModTime()) {
		return nil
	}
	f, err := os.Open(j.file)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.NewSectionReader(f, j.at, 1<<40))
	if err != nil {
		return err
	}
	// An unfinished last line is a write in progress or a crash. It never
	// took effect.
	raw = raw[:bytes.LastIndexByte(raw, '\n')+1]
	for line := range bytes.Lines(raw) {
		var e event
		if json.Unmarshal(line, &e, json.RejectUnknownMembers(true)) != nil {
			return errCorrupt
		}
		last := ""
		if n := len(j.log); n > 0 {
			last = j.log[n-1].Hash
		}
		if e.Seq != len(j.log)+1 || e.Previous != last || e.Hash != e.digest() || j.lookup(e.Realm, identity{e.Issuer, e.Subject}) != e.Before {
			return errCorrupt
		}
		j.play(e)
		j.at += int64(len(line))
	}
	j.info = info
	return nil
}

func (j *journal) play(e event) {
	j.log = append(j.log, e)
	realm := j.now[e.Realm]
	if realm == nil {
		realm = map[identity]string{}
		j.now[e.Realm] = realm
	}
	id := identity{e.Issuer, e.Subject}
	if e.After == "" {
		delete(realm, id)
	} else {
		realm[id] = e.After
	}
}
func (j *journal) lookup(realm string, id identity) string { return j.now[realm][id] }

// account returns the mapped account or an empty string.
func (j *journal) account(realm string, id identity) (string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.refresh(); err != nil {
		return "", err
	}
	return j.lookup(realm, id), nil
}

func (j *journal) history() ([]event, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	err := j.refresh()
	return slices.Clone(j.log), err
}

type change struct {
	Op, By, Reason, Realm string
	ID                    identity
	Account               string // empty removes the link
	Expect                string // account the caller believes is linked now
	Share                 bool   // accept that another identity holds the account
	Reverts               int
}

// commit appends one change or explains why it conflicts with current state.
func (j *journal) commit(c change) (event, error) {
	f, err := os.OpenFile(j.file, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return event{}, err
	}
	defer f.Close()
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return event{}, err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err = j.refresh(); err != nil {
		return event{}, err
	}
	if c.Reverts > 0 {
		if c.Reverts > len(j.log) {
			return event{}, errors.New("no such change")
		}
		old := j.log[c.Reverts-1]
		c.Realm, c.ID, c.Expect, c.Account = old.Realm, identity{old.Issuer, old.Subject}, old.After, old.Before
	}
	if !note.MatchString(c.By) || !note.MatchString(c.Reason) {
		return event{}, errors.New("every account change needs --by and --reason in printable ASCII")
	}
	if !label.MatchString(c.Realm) || c.ID.Issuer == "" || len(c.ID.Issuer) > 300 || !subject.MatchString(c.ID.Subject) || c.Account != "" && !account.MatchString(c.Account) {
		return event{}, errors.New("--account must be 1-64 letters, digits or ._@- and the identity must be a stable subject")
	}
	held := j.lookup(c.Realm, c.ID)
	if held != c.Expect {
		return event{}, fmt.Errorf("%w: this identity is linked to %q, not %q", errConflict, held, c.Expect)
	}
	if held == c.Account {
		return event{}, fmt.Errorf("%w: nothing to change", errConflict)
	}
	shared := false
	for other, name := range j.now[c.Realm] {
		// Many legacy apps compare user names without case.
		if other != c.ID && c.Account != "" && strings.EqualFold(name, c.Account) {
			if !c.Share {
				return event{}, fmt.Errorf("%w: account %s already belongs to %s %s. Pass --share only if both identities are the same person", errConflict, name, other.Issuer, other.Subject)
			}
			shared = true
		}
	}
	e := event{Seq: len(j.log) + 1, Time: time.Now().UTC().Truncate(time.Millisecond), Op: c.Op, By: c.By, Reason: c.Reason, Realm: c.Realm, Issuer: c.ID.Issuer, Subject: c.ID.Subject, Before: held, After: c.Account, Reverts: c.Reverts, Shared: shared}
	if len(j.log) > 0 {
		e.Previous = j.log[len(j.log)-1].Hash
	}
	e.Hash = e.digest()
	line, err := json.Marshal(e, json.Deterministic(true))
	if err != nil {
		return event{}, err
	}
	// Drop the remains of an interrupted write, then append and flush.
	if err = f.Truncate(j.at); err != nil {
		return event{}, err
	}
	if _, err = f.WriteAt(append(line, '\n'), j.at); err == nil {
		err = f.Sync()
	}
	if err == nil && e.Seq == 1 {
		err = syncFolder(filepath.Dir(j.file))
	}
	if err != nil {
		return event{}, errors.Join(err, f.Truncate(j.at))
	}
	return e, j.refresh()
}

func syncFolder(folder string) error {
	d, err := os.Open(folder)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// reference is what an unknown user can read out to the operator.
func reference(realm string, id identity) string {
	sum := sha256.Sum256([]byte(realm + "\n" + id.Issuer + "\n" + id.Subject))
	return strings.ToLower(base32.StdEncoding.EncodeToString(sum[:10]))[:12]
}

// provisioned names an account for a first-time user without asking any claim
// that could match somebody else.
func provisioned(realm string, id identity) string { return "u-" + reference(realm, id) }

// waiting remembers recently refused identities so that an operator can link
// one by its reference. It is bounded, volatile and holds no email address.
type waiting struct {
	file string
	mu   sync.Mutex
	list []refused
}
type refused struct {
	Ref   string    `json:"ref"`
	App   string    `json:"app"`
	Realm string    `json:"accounts"`
	ID    identity  `json:"identity"`
	Time  time.Time `json:"time"`
}

func (w *waiting) add(r refused) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if slices.ContainsFunc(w.list, func(o refused) bool { return o.Ref == r.Ref && o.App == r.App }) {
		return
	}
	w.list = append(w.list, r)
	if len(w.list) > 100 {
		w.list = w.list[1:]
	}
	b, _ := json.Marshal(w.list)
	if os.WriteFile(w.file+".next", b, 0600) == nil {
		os.Rename(w.file+".next", w.file)
	}
}
func readWaiting(file string) (list []refused) {
	if b, err := os.ReadFile(file); err == nil {
		json.Unmarshal(b, &list)
	}
	return
}
