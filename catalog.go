package main

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Two documents with different owners. The catalog belongs to service teams and
// may only narrow what the operator's policy already allows. No field in either
// document is copied into Apache before it matches one of these closed patterns.
var (
	label    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	domain   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	uuid     = regexp.MustCompile(`^[a-f0-9]{8}-([a-f0-9]{4}-){3}[a-f0-9]{12}$`)
	opaqueID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)
	prefix   = regexp.MustCompile(`^/([a-z0-9][a-z0-9_-]{0,31}/){1,3}$`)
	header   = regexp.MustCompile(`^(X-[A-Za-z0-9]+(-[A-Za-z0-9]+)*|Remote-User)$`)
	sockPath = regexp.MustCompile(`^/[a-z0-9/._-]{1,90}$`)
	hostname = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

const (
	maxDocument = 64 << 10
	maxApps     = 100
)

// require lists claims that Apache and the boundary both enforce.
type require struct {
	Domain string   `json:"domain,omitzero"`
	Tenant string   `json:"tenant,omitzero"`
	Groups []string `json:"groups,omitzero"`
}

// app is one team-owned catalog entry. Upstream is a name from the policy, never an address.
type app struct {
	Name         string  `json:"name"`
	Provider     string  `json:"provider"`
	Upstream     string  `json:"upstream"`
	Path         string  `json:"path,omitzero"`
	Host         string  `json:"host,omitzero"`
	Require      require `json:"require"`
	UnknownUsers string  `json:"unknown_users,omitzero"`
}
type catalog struct {
	Apps []app `json:"apps"`
}

type provider struct {
	Kind       string   `json:"kind"`
	PublicURL  string   `json:"public_url"`
	HostSuffix string   `json:"host_suffix,omitzero"`
	Listen     int      `json:"listen"`
	ClientID   string   `json:"client_id"`
	Domains    []string `json:"domains,omitzero"`
	Tenant     string   `json:"tenant,omitzero"`
	name       string
	synthetic  bool
}
type upstream struct {
	URL            string   `json:"url"`
	Provider       string   `json:"provider"`
	IdentityHeader string   `json:"identity_header"`
	Accounts       string   `json:"accounts"`
	Groups         []string `json:"groups,omitzero"`
	AllowProvision bool     `json:"allow_provision,omitzero"`
}
type limits struct {
	BodyMB        int `json:"max_body_mb,omitzero"`
	ResponseS     int `json:"response_timeout_s,omitzero"`
	StreamMinutes int `json:"max_stream_minutes,omitzero"`
}
type policy struct {
	Providers map[string]*provider `json:"providers"`
	Upstreams map[string]upstream  `json:"upstreams"`
	Limits    limits               `json:"limits,omitzero"`
}

// decode rejects unknown members, duplicate members, case variants, invalid
// UTF-8 and trailing data. The older encoding/json accepts the middle three.
func decode(r io.Reader, into any) error {
	b, err := io.ReadAll(io.LimitReader(r, maxDocument+1))
	if err != nil || len(b) > maxDocument {
		return errors.New("document unreadable or larger than 64 KiB")
	}
	if err := json.Unmarshal(bytes.TrimSpace(b), into, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("not the expected JSON document: %w", err)
	}
	return nil
}

func readPolicy(file string) (*policy, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var p policy
	if err := decode(f, &p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return &p, p.check()
}

func (p *policy) check() error {
	bad := func(where, why string) error { return fmt.Errorf("policy rejected: %s: %s", where, why) }
	if len(p.Providers) == 0 || len(p.Upstreams) == 0 {
		return bad("document", "needs at least one provider and one upstream")
	}
	l := &p.Limits
	l.BodyMB, l.ResponseS, l.StreamMinutes = fallback(l.BodyMB, 16), fallback(l.ResponseS, 30), fallback(l.StreamMinutes, 60)
	if l.BodyMB < 1 || l.BodyMB > 1024 || l.ResponseS < 1 || l.ResponseS > 600 || l.StreamMinutes < 1 || l.StreamMinutes > 1440 {
		return bad("limits", "body 1-1024 MB, response 1-600 s, stream 1-1440 minutes")
	}
	bases := map[string]bool{}
	for name, pr := range p.Providers {
		if pr == nil || !label.MatchString(name) {
			return bad("provider", "name must be a short lower-case label")
		}
		pr.name = name
		u, err := url.Parse(pr.PublicURL)
		if err != nil || u.Scheme+"://"+u.Host != pr.PublicURL || u.Port() != "" && !pr.synthetic {
			return bad(name, "public_url must be https://host without port or path")
		}
		if !pr.synthetic && (u.Scheme != "https" || !domain.MatchString(u.Host)) {
			return bad(name, "public_url must be https://host without port or path")
		}
		if bases[pr.PublicURL] {
			return bad(name, "public_url is already used by another provider")
		}
		bases[pr.PublicURL] = true
		if s := pr.HostSuffix; s != "" && (len(s) > 200 || s[0] != '.' || !domain.MatchString("a"+s)) {
			return bad(name, "host_suffix must look like .apps.example.com")
		}
		if pr.Listen < 1024 || pr.Listen > 65535 || pr.Listen == controlPort {
			return bad(name, "listen must be an unprivileged port other than "+strconv.Itoa(controlPort))
		}
		switch pr.Kind {
		case "google":
			if !opaqueID.MatchString(pr.ClientID) || len(pr.Domains) == 0 || pr.Tenant != "" || slices.ContainsFunc(pr.Domains, func(d string) bool { return !domain.MatchString(d) }) {
				return bad(name, "google needs client_id and at least one Workspace domain")
			}
		case "entra":
			if !(uuid.MatchString(pr.ClientID) || pr.synthetic) || !uuid.MatchString(pr.Tenant) || len(pr.Domains) != 0 {
				return bad(name, "entra needs a client UUID and exactly one tenant UUID")
			}
		default:
			return bad(name, "kind must be google or entra")
		}
	}
	for name, up := range p.Upstreams {
		pr := p.Providers[up.Provider]
		switch {
		case !label.MatchString(name) || !label.MatchString(up.Accounts):
			return bad("upstream "+name, "name and accounts must be short lower-case labels")
		case pr == nil:
			return bad("upstream "+name, "unknown provider")
		case !header.MatchString(up.IdentityHeader) || reserved(up.IdentityHeader):
			return bad("upstream "+name, "identity_header must be X-Something or Remote-User and not a gateway or forwarding header")
		case len(up.Groups) > 0 && pr.Kind != "entra":
			return bad("upstream "+name, "Google ID tokens carry no groups claim")
		case slices.ContainsFunc(up.Groups, func(g string) bool { return !uuid.MatchString(g) }):
			return bad("upstream "+name, "groups must be Entra object IDs")
		}
		if err := checkAddress(up.URL); err != nil {
			return bad("upstream "+name, err.Error())
		}
	}
	return nil
}

func fallback(n, standard int) int {
	if n == 0 {
		return standard
	}
	return n
}

func checkAddress(raw string) error {
	if file, ok := strings.CutPrefix(raw, "unix:"); ok {
		if !sockPath.MatchString(file) || path.Clean(file) != file {
			return errors.New("socket path must be absolute and clean")
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Scheme+"://"+u.Host != raw {
		return errors.New("url must be http(s)://host[:port] or unix:/path")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("invalid port")
		}
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
		return checkIP(ip)
	}
	if !hostname.MatchString(u.Hostname()) || u.Hostname() == "localhost" || strings.HasSuffix(u.Hostname(), ".localhost") {
		return errors.New("invalid or local host name")
	}
	return nil
}

// Cloud metadata services outside the link-local ranges.
var metadata = []netip.Addr{netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254")}

// checkIP also runs on every dial, after DNS resolution, so a name that later
// points at a metadata or loopback address is refused as well.
func checkIP(ip netip.Addr) error {
	ip = ip.Unmap().WithZone("")
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || slices.Contains(metadata, ip) {
		return errors.New("loopback, link-local and cloud metadata addresses are not allowed")
	}
	return nil
}

func readCatalog(r io.Reader, p *policy) (*catalog, error) {
	var c catalog
	if err := decode(r, &c); err != nil {
		return nil, fmt.Errorf("catalog rejected: %w", err)
	}
	if err := c.check(p); err != nil {
		return nil, fmt.Errorf("catalog rejected: %w", err)
	}
	return &c, nil
}

func (c *catalog) check(p *policy) error {
	if len(c.Apps) == 0 || len(c.Apps) > maxApps {
		return fmt.Errorf("list 1 to %d apps", maxApps)
	}
	names := map[string]bool{}
	for i := range c.Apps {
		a := &c.Apps[i]
		if !label.MatchString(a.Name) {
			return fmt.Errorf("app %d: name must be a short lower-case label", i+1)
		}
		if names[a.Name] {
			return fmt.Errorf("%s: name used twice", a.Name)
		}
		names[a.Name] = true
		if err := a.check(p); err != nil {
			return fmt.Errorf("%s: %w", a.Name, err)
		}
		for _, other := range c.Apps[:i] {
			if a.Host != "" && a.Host == other.Host {
				return fmt.Errorf("%s: host already belongs to %s", a.Name, other.Name)
			}
			if a.Path != "" && other.Path != "" && a.Provider == other.Provider && (strings.HasPrefix(a.Path, other.Path) || strings.HasPrefix(other.Path, a.Path)) {
				return fmt.Errorf("%s: path overlaps %s", a.Name, other.Name)
			}
		}
	}
	slices.SortFunc(c.Apps, func(a, b app) int { return strings.Compare(a.Name, b.Name) })
	return nil
}

func (a *app) check(p *policy) error {
	pr := p.Providers[a.Provider]
	if pr == nil {
		return fmt.Errorf("provider must be one of %v", slices.Sorted(maps.Keys(p.Providers)))
	}
	up, ok := p.Upstreams[a.Upstream]
	if !ok {
		return fmt.Errorf("upstream must be a name the operator allowed: %v", slices.Sorted(maps.Keys(p.Upstreams)))
	}
	if up.Provider != a.Provider {
		return fmt.Errorf("upstream %s is only available through %s", a.Upstream, up.Provider)
	}
	switch {
	case (a.Path == "") == (a.Host == ""):
		return errors.New("set either path or host")
	case a.Path != "" && (!prefix.MatchString(a.Path) || strings.HasPrefix(a.Path, "/id/")):
		return errors.New("path must look like /team/app/ and may not use /id/")
	case a.Host != "":
		first, found := strings.CutSuffix(a.Host, pr.HostSuffix)
		if pr.HostSuffix == "" || !found || !label.MatchString(first) || "https://"+a.Host == pr.PublicURL {
			return fmt.Errorf("host must be one label followed by %q", pr.HostSuffix)
		}
		for _, other := range p.Providers {
			if strings.HasSuffix(other.PublicURL, "://"+a.Host) {
				return errors.New("host is reserved for a provider")
			}
		}
	}
	switch pr.Kind {
	case "google":
		if a.Require.Tenant != "" || len(a.Require.Groups) > 0 {
			return errors.New("google apps require a domain only, because Google ID tokens carry no groups claim")
		}
		if !slices.Contains(pr.Domains, a.Require.Domain) {
			return fmt.Errorf("require.domain must be one of %v", pr.Domains)
		}
	case "entra":
		if a.Require.Domain != "" || a.Require.Tenant != pr.Tenant {
			return fmt.Errorf("require.tenant must be %s", pr.Tenant)
		}
	}
	if len(a.Require.Groups) > 50 {
		return errors.New("at most 50 groups")
	}
	if len(up.Groups) > 0 && len(a.Require.Groups) == 0 {
		return fmt.Errorf("upstream %s must be limited to groups from %v", a.Upstream, up.Groups)
	}
	for i, g := range a.Require.Groups {
		if !uuid.MatchString(g) || slices.Contains(a.Require.Groups[:i], g) {
			return errors.New("groups must be distinct Entra object IDs")
		}
		if len(up.Groups) > 0 && !slices.Contains(up.Groups, g) {
			return fmt.Errorf("group %s is wider than the operator allows for %s", g, a.Upstream)
		}
	}
	switch a.UnknownUsers {
	case "":
		a.UnknownUsers = "deny"
	case "deny":
	case "provision":
		if !up.AllowProvision {
			return fmt.Errorf("the operator does not allow account provisioning for %s", a.Upstream)
		}
	default:
		return errors.New("unknown_users must be deny or provision")
	}
	return nil
}

func (p *provider) secure() bool { return strings.HasPrefix(p.PublicURL, "https:") }

func (p *provider) issuer() string {
	switch {
	case p.synthetic:
		return p.PublicURL
	case p.Kind == "google":
		return "https://accounts.google.com"
	}
	return "https://login.microsoftonline.com/" + p.Tenant + "/v2.0"
}

// origin is the browser-visible scheme, host and optional port of an app.
func (a app) origin(p *provider) string {
	if a.Host == "" {
		return p.PublicURL
	}
	u, _ := url.Parse(p.PublicURL)
	if u.Port() != "" {
		return u.Scheme + "://" + a.Host + ":" + u.Port()
	}
	return u.Scheme + "://" + a.Host
}
func (a app) root() string {
	if a.Path != "" {
		return a.Path
	}
	return "/"
}
