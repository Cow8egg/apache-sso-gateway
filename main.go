// Command gateway puts legacy web apps behind Google Workspace or Microsoft
// Entra sign-in. It validates a service catalog, renders and reloads Apache with
// mod_auth_openidc, maps verified identities to local accounts and proxies requests.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	dir       = "/tmp/sso/"
	configDir = "/etc/gateway/"
	secretDir = "/run/policy/"
	stateDir  = "/var/lib/gateway/"
)

const usage = `Run
  gateway serve                  serve the policy and catalog in /etc/gateway
  gateway lab                    serve a local lab with synthetic Google and Entra sign-in
  gateway iap                    serve one upstream behind Google IAP assertions

Change routes, catalog on standard input
  gateway check                  validate /etc/gateway offline, including apache2 -t
  gateway preview < catalog.json print the Apache diff, change nothing
  gateway apply < catalog.json   check, switch atomically, reload, confirm or roll back
  gateway rollback               re-apply the previous catalog
  gateway status                 print the live generation and catalog

Change accounts (every change needs --by and --reason)
  gateway accounts list | log | verify | pending
  gateway accounts link --app NAME (--ref REF | --subject ID) --account USER [--replace USER] [--share]
  gateway accounts unlink --app NAME (--ref REF | --subject ID) --account USER
  gateway accounts revert --change N

Exit 0 on success, 1 on error. See docs/operations.md.`

func main() {
	args := os.Args[1:]
	if len(args) == 1 && (args[0] == "--help" || args[0] == "help") {
		fmt.Println(usage)
		return
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(1)
	}
	if err := run(args, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	if args[0] == "accounts" {
		return accounts(args[1:], out)
	}
	if len(args) != 1 {
		return errors.New(usage)
	}
	switch args[0] {
	case "serve":
		return serve()
	case "check":
		return check(out)
	case "lab":
		return lab()
	case "iap":
		return iapServer()
	case "status":
		p, err := runtimePolicy()
		if err != nil {
			return err
		}
		i := newInstaller()
		id, err := i.current()
		if err != nil {
			return err
		}
		c, err := watch(i.live(), p)()
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "generation", id)
		for _, a := range c.Apps {
			fmt.Fprintf(out, "%s %s%s -> %s\n", a.Name, a.origin(p.Providers[a.Provider]), a.root(), a.Upstream)
		}
		return nil
	case "apply", "preview", "rollback":
		p, err := runtimePolicy()
		if err != nil {
			return err
		}
		i := newInstaller()
		if args[0] == "rollback" {
			f, err := os.Open(filepath.Join(i.run, "previous", "catalog.json"))
			if err != nil {
				return errors.New("no previous generation")
			}
			defer f.Close()
			in = f
		}
		c, err := readCatalog(in, p)
		if err != nil {
			return err
		}
		how := apply
		if args[0] == "preview" {
			how = preview
		}
		return i.install(c, p, how, out)
	}
	return errors.New(usage)
}

func newInstaller() *installer {
	return &installer{run: strings.TrimSuffix(dir, "/"), state: stateDir, web: apache{dir}, patience: 5 * time.Second}
}

// runtimePolicy is the validated copy that the running gateway wrote.
func runtimePolicy() (*policy, error) {
	b, err := os.Open(dir + "policy.json")
	if err != nil {
		return nil, errors.New("run this inside a running gateway")
	}
	defer b.Close()
	var p policy
	if err := decode(b, &p); err != nil {
		return nil, err
	}
	if _, err := os.Stat(dir + "synthetic"); err == nil {
		for _, pr := range p.Providers {
			pr.synthetic = true
		}
	}
	return &p, p.check()
}

func accounts(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	var f struct {
		app, ref, subject, account, replace, by, reason string
		share                                           bool
		change                                          int
	}
	set := flag.NewFlagSet("accounts", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	set.StringVar(&f.app, "app", "", "")
	set.StringVar(&f.ref, "ref", "", "")
	set.StringVar(&f.subject, "subject", "", "")
	set.StringVar(&f.account, "account", "", "")
	set.StringVar(&f.replace, "replace", "", "")
	set.StringVar(&f.by, "by", "", "")
	set.StringVar(&f.reason, "reason", "", "")
	set.BoolVar(&f.share, "share", false, "")
	set.IntVar(&f.change, "change", 0, "")
	if err := set.Parse(args[1:]); err != nil || set.NArg() != 0 {
		return errors.New(usage)
	}
	j := openJournal(stateDir)
	switch args[0] {
	case "list":
		events, err := j.history()
		if err != nil {
			return err
		}
		// Print each identity once, at its latest change.
		for _, e := range events {
			if e.After != "" && j.lookup(e.Realm, identity{e.Issuer, e.Subject}) == e.After && lastFor(events, e) {
				fmt.Fprintf(out, "%s\t%s\t%s %s\tchange %d\n", e.Realm, e.After, e.Issuer, e.Subject, e.Seq)
			}
		}
		return nil
	case "log":
		events, err := j.history()
		for _, e := range events {
			fmt.Fprintf(out, "%d %s %s %s: %q -> %q for %s %s by %s: %s\n", e.Seq, e.Time.Format(time.RFC3339), e.Op, e.Realm, e.Before, e.After, e.Issuer, e.Subject, e.By, e.Reason)
		}
		return err
	case "verify":
		events, err := j.history()
		if err != nil {
			return err
		}
		head := "empty"
		if len(events) > 0 {
			head = events[len(events)-1].Hash
		}
		fmt.Fprintf(out, "%d changes, chain intact, head %s\n", len(events), head)
		return nil
	case "pending":
		for _, r := range readWaiting(dir + "pending.json") {
			fmt.Fprintf(out, "%s\t%s\t%s %s\t%s\n", r.Ref, r.App, r.ID.Issuer, r.ID.Subject, r.Time.Format(time.RFC3339))
		}
		return nil
	case "revert":
		if f.change < 1 {
			return errors.New("name the change number from: gateway accounts log")
		}
		return report(out)(j.commit(change{Op: "revert", By: f.by, Reason: f.reason, Reverts: f.change, Share: f.share}))
	case "link", "unlink":
		p, err := runtimePolicy()
		if err != nil {
			return err
		}
		realm, id, err := target(p, f.app, f.ref, f.subject)
		if err != nil {
			return err
		}
		if f.account == "" {
			return errors.New("name the --account")
		}
		c := change{Op: args[0], By: f.by, Reason: f.reason, Realm: realm, ID: id, Account: f.account, Expect: f.replace, Share: f.share}
		if args[0] == "unlink" {
			c.Account, c.Expect = "", f.account
		}
		return report(out)(j.commit(c))
	}
	return errors.New(usage)
}

func lastFor(events []event, e event) bool {
	for _, later := range events[e.Seq:] {
		if later.Realm == e.Realm && later.Issuer == e.Issuer && later.Subject == e.Subject {
			return false
		}
	}
	return true
}

func report(out io.Writer) func(event, error) error {
	return func(e event, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "change %d: %s %s, %s -> %s\n", e.Seq, e.Realm, e.Subject, strconv.Quote(e.Before), strconv.Quote(e.After))
		return nil
	}
}

// target resolves the identity an operator names. A bare subject is combined with
// the issuer of the app's provider, so it can't refer to another directory.
func target(p *policy, name, ref, subject string) (string, identity, error) {
	if name, err := os.ReadFile(dir + "iap"); err == nil {
		// Behind IAP there is one app and one issuer.
		if up, ok := p.Upstreams[string(name)]; ok && ref == "" && strings.Contains(subject, ":") {
			return up.Accounts, identity{iapIssuer, subject}, nil
		}
		return "", identity{}, errors.New("--subject must be the complete assertion subject, such as accounts.google.com:123")
	}
	c, err := watch(filepath.Join(dir, "live"), p)()
	if err != nil {
		return "", identity{}, err
	}
	for _, a := range c.Apps {
		if a.Name != name {
			continue
		}
		pr := p.Providers[a.Provider]
		realm := p.Upstreams[a.Upstream].Accounts
		switch {
		case (ref == "") == (subject == ""):
			return "", identity{}, errors.New("name either --ref or --subject")
		case ref != "":
			for _, r := range readWaiting(dir + "pending.json") {
				if r.Ref == ref && r.App == name && r.Realm == realm {
					return realm, r.ID, nil
				}
			}
			return "", identity{}, errors.New("no pending sign-in with that reference for this app")
		case pr.Kind == "entra" && uuid.MatchString(subject):
			return realm, identity{pr.issuer(), pr.Tenant + "/" + subject}, nil
		case pr.Kind == "google" && opaqueID.MatchString(subject):
			return realm, identity{pr.issuer(), subject}, nil
		}
		return "", identity{}, errors.New("--subject must be a Google sub or an Entra object ID, never an email address")
	}
	return "", identity{}, errors.New("no such app in the live catalog")
}
