package main

import (
	"encoding/json/v2"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const groupA, groupB = "11111111-0000-4000-8000-000000000001", "11111111-0000-4000-8000-000000000002"

func testPolicy(t testing.TB) *policy {
	t.Helper()
	p, err := labPolicy(18080, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	p.Upstreams["wiki"] = upstream{URL: "http://wiki:8080", Provider: "entra", IdentityHeader: "X-Remote-User", Accounts: "wiki", AllowProvision: true}
	return p
}

func livePolicy(t testing.TB) *policy {
	t.Helper()
	p, err := readPolicy("examples/site/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const reportsRow = `{"name":"reports","provider":"google","upstream":"reports","path":"/reports/","require":{"domain":"studio.example"}}`
const ordersRow = `{"name":"orders","provider":"entra","upstream":"orders","path":"/orders/","require":{"tenant":"` + labTenant + `"}}`

func document(rows ...string) string { return `{"apps":[` + strings.Join(rows, ",") + `]}` }

func TestCatalog(t *testing.T) {
	p := testPolicy(t)
	host := `{"name":"wiki","provider":"entra","upstream":"wiki","host":"wiki.entra.localhost","require":{"tenant":"` + labTenant + `","groups":["` + groupA + `"]},"unknown_users":"provision"}`
	replace := func(row, old, new string) string {
		if !strings.Contains(row, old) {
			t.Fatal("test row lacks", old)
		}
		return document(strings.Replace(row, old, new, 1))
	}
	for name, s := range map[string]string{
		"empty":                      "",
		"no apps":                    `{"apps":[]}`,
		"trailing data":              document(reportsRow) + "{}",
		"unknown member":             replace(reportsRow, `"path"`, `"directives":"Require all granted","path"`),
		"case variant":               replace(reportsRow, `"path"`, `"Path"`),
		"duplicate member":           replace(reportsRow, `"path"`, `"upstream":"orders","path"`),
		"invalid UTF-8":              replace(reportsRow, "studio.example", "studio.example\xff"),
		"too large":                  document(reportsRow) + strings.Repeat(" ", maxDocument),
		"duplicate app":              document(ordersRow, ordersRow),
		"provider of other app":      replace(reportsRow, `"google"`, `"entra"`),
		"upstream of other provider": replace(ordersRow, `"upstream":"orders"`, `"upstream":"reports"`),
		"upstream address":           replace(ordersRow, `"upstream":"orders"`, `"upstream":"http://169.254.169.254"`),
		"foreign domain":             replace(reportsRow, "studio.example", "outside.example"),
		"foreign tenant":             replace(ordersRow, labTenant, otherTenant),
		"missing requirement":        replace(ordersRow, `"tenant":"`+labTenant+`"`, ``),
		"groups on google":           replace(reportsRow, `"domain"`, `"groups":["`+groupA+`"],"domain"`),
		"newline in group":           replace(host, groupA, groupA+`\nRequire all granted`),
		"duplicate group":            replace(host, `"`+groupA+`"`, `"`+groupA+`","`+groupA+`"`),
		"newline in path":            replace(reportsRow, "/reports/", `/reports/>\nRequire all granted\n<Location /x/`),
		"dot segment":                replace(reportsRow, "/reports/", "/reports/../"),
		"root path":                  replace(reportsRow, "/reports/", "/"),
		"issuer path":                replace(reportsRow, "/reports/", "/id/x/"),
		"gateway path":               replace(reportsRow, "/reports/", "/_gateway/"),
		"path and host":              replace(host, `"host"`, `"path":"/wiki/","host"`),
		"neither path nor host":      replace(reportsRow, `"path":"/reports/",`, ``),
		"foreign host":               replace(host, "wiki.entra.localhost", "wiki.example.com"),
		"nested host":                replace(host, "wiki.entra", "a.wiki.entra"),
		"unapproved provision":       replace(ordersRow, `"path"`, `"unknown_users":"provision","path"`),
		"unknown policy":             replace(ordersRow, `"path"`, `"unknown_users":"allow","path"`),
		"overlapping paths":          document(ordersRow, strings.NewReplacer(`"name":"orders"`, `"name":"other"`, "/orders/", "/orders/new/").Replace(ordersRow)),
		"same host":                  document(host, strings.Replace(host, `"name":"wiki"`, `"name":"other"`, 1)),
		"missing group floor":        document(`{"name":"gitea","provider":"entra","upstream":"gitea","host":"gitea.entra.localhost","require":{"tenant":"` + labTenant + `"}}`),
		"group above floor":          document(`{"name":"gitea","provider":"entra","upstream":"gitea","host":"gitea.entra.localhost","require":{"tenant":"` + labTenant + `","groups":["` + groupA + `"]}}`),
	} {
		if _, err := readCatalog(strings.NewReader(s), p); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	a, err := readCatalog(strings.NewReader(document(reportsRow, ordersRow, host)), p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := readCatalog(strings.NewReader(document(host, ordersRow, reportsRow)), p)
	if err != nil {
		t.Fatal(err)
	}
	out := render(a, p, "g")
	if out != render(b, p, "g") {
		t.Fatal("output depended on order")
	}
	for _, directive := range []string{"Require claim hd:studio.example", "Require claim tid:" + labTenant, "Require claim groups:" + groupA, "Require claim iss:http://127.0.0.1:18081", "OIDCRemoteUserClaim sub", "OIDCRemoteUserClaim oid", "OIDCPKCEMethod S256", "RequestHeader unset X-Gateway-App early", "RequestHeader unset X-Gateway-Subject early", "RequestHeader unset X-Gateway-Object early", "OIDCPassClaimsAs environment", "OIDCPassAccessToken Off", "AuthzSendForbiddenOnFailure On", "RequestHeader unset Authorization"} {
		if !strings.Contains(out, directive) {
			t.Fatal("missing", directive)
		}
	}
	if strings.Contains(out, "wiki:8080") {
		t.Fatal("Apache must only ever know the private boundary socket")
	}
}

func TestPolicy(t *testing.T) {
	for _, bad := range []string{"http://169.254.169.254", "http://[fe80::1]", "http://127.0.0.1:8080", "http://[::1]:80", "http://[::ffff:127.0.0.1]", "http://[::ffff:169.254.169.254]", "http://0.0.0.0", "http://168.63.129.16", "http://100.100.100.200", "http://[fd00:ec2::254]", "http://localhost:80", "http://a.localhost", "http://user@host", "http://host/path", "http://host?x", "ftp://host", "host", "http://host:0", "http://host\n", "unix:/tmp/../etc/x", "unix:relative", "http://HOST"} {
		if checkAddress(bad) == nil {
			t.Errorf("accepted upstream %q", bad)
		}
	}
	for _, good := range []string{"http://wiki:8080", "https://10.2.3.4", "http://[fd12::5]:80", "unix:/run/app.sock"} {
		if err := checkAddress(good); err != nil {
			t.Error(good, err)
		}
	}
	for _, name := range []string{"X-Gateway-App", "X-Forwarded-For", "Cookie", "Host", "X_User", "X-User\nX", "Authorization"} {
		p := testPolicy(t)
		up := p.Upstreams["wiki"]
		up.IdentityHeader = name
		p.Upstreams["wiki"] = up
		if p.check() == nil {
			t.Errorf("accepted identity header %q", name)
		}
	}
	if err := checkIP(netip.MustParseAddr("192.168.1.10")); err != nil {
		t.Error("private networks are where legacy apps live")
	}
}

func TestProfiles(t *testing.T) {
	p := livePolicy(t)
	f, err := os.Open("examples/site/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := readCatalog(f, p)
	if err != nil {
		t.Fatal(err)
	}
	s := render(c, p, "g")
	for _, forbidden := range []string{"/id/", "localhost", labTenant, "common/", "http://accounts.google.com"} {
		if strings.Contains(s, forbidden) {
			t.Fatal("unexpected provider setting", forbidden)
		}
	}
	for _, want := range []string{"OIDCSSLValidateServer On", "OIDCProviderMetadataURL https://accounts.google.com/.well-known/openid-configuration", "OIDCProviderMetadataURL https://login.microsoftonline.com/" + p.Providers["entra"].Tenant + "/v2.0/.well-known/openid-configuration", "Require claim iss:https://accounts.google.com\n", "Require claim iss:https://login.microsoftonline.com/" + p.Providers["entra"].Tenant + "/v2.0\n"} {
		if !strings.Contains(s, want) {
			t.Fatal("missing", want)
		}
	}
	for _, a := range c.Apps {
		if want := "OIDCRedirectURI https://" + strings.TrimPrefix(a.origin(p.Providers[a.Provider]), "https://") + callbackPath; !strings.Contains(s, want) {
			t.Fatal("missing", want)
		}
	}
	for what, spoil := range map[string]func(p *policy){
		"host injection": func(p *policy) { p.Providers["google"].PublicURL += "\nRequire all granted" },
		"plain HTTP":     func(p *policy) { p.Providers["google"].PublicURL = "http://apps.studio.example" },
		"shared tenant":  func(p *policy) { p.Providers["entra"].Tenant = "common" },
		"wide suffix":    func(p *policy) { p.Providers["entra"].HostSuffix = "." },
		"client":         func(p *policy) { p.Providers["entra"].ClientID = "x y" },
		"control port":   func(p *policy) { p.Providers["entra"].Listen = controlPort },
	} {
		p := livePolicy(t)
		spoil(p)
		if p.check() == nil {
			t.Error("accepted", what)
		}
	}
}

func structure(config string) []string {
	var out []string
	depth := []string{}
	for line := range strings.Lines(config) {
		word, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		word = strings.TrimSpace(word)
		switch {
		case strings.HasPrefix(word, "</"):
			if len(depth) == 0 || "</"+depth[len(depth)-1]+">" != word {
				return append(out, "UNBALANCED")
			}
			depth = depth[:len(depth)-1]
		case strings.HasPrefix(word, "<"):
			depth = append(depth, strings.Trim(word, "<>"))
		}
		out = append(out, strings.Join(depth, "/")+" "+word)
	}
	if len(depth) > 0 {
		out = append(out, "UNBALANCED")
	}
	return out
}

// expected builds a catalog of the same shape from constants only.
func expected(c *catalog, p *policy) *catalog {
	twin := &catalog{}
	for i, a := range c.Apps {
		b := app{Name: fmt.Sprintf("n%03d", i), Provider: a.Provider, Upstream: a.Upstream, Require: require{Domain: a.Require.Domain, Tenant: a.Require.Tenant}}
		if a.Host != "" {
			b.Host = b.Name + p.Providers[a.Provider].HostSuffix
		} else {
			b.Path = "/" + b.Name + "/"
		}
		for g := range a.Require.Groups {
			b.Require.Groups = append(b.Require.Groups, fmt.Sprintf("22222222-0000-4000-8000-%012d", g))
		}
		twin.Apps = append(twin.Apps, b)
	}
	return twin
}

func assertInert(t *testing.T, c *catalog, p *policy) {
	t.Helper()
	config := render(c, p, "0123456789abcdef")
	if !slices.Equal(structure(config), structure(render(expected(c, p), p, "0123456789abcdef"))) {
		t.Fatalf("catalog changed the structure of the configuration: %+v", c)
	}
	for _, line := range strings.Split(config, "\n") {
		if strings.HasSuffix(line, "\\") {
			t.Fatal("line continuation")
		}
	}
	for _, a := range c.Apps {
		if n := strings.Count(config, "RequestHeader set X-Gateway-App "+a.Name+"\n"); n != 1 {
			t.Fatalf("%s has %d locations", a.Name, n)
		}
	}
}

// FuzzCatalog feeds arbitrary bytes. Whatever is accepted must render to
// exactly the structure of a constant catalog of the same shape.
func FuzzCatalog(f *testing.F) {
	f.Add([]byte(document(reportsRow, ordersRow)))
	f.Add([]byte(document(strings.Replace(reportsRow, "/reports/", "/a/b_c/", 1))))
	f.Add([]byte(document(`{"name":"w","provider":"entra","upstream":"wiki","host":"w.entra.localhost","require":{"tenant":"` + labTenant + `","groups":["` + groupA + `","` + groupB + `"]}}`)))
	p := testPolicy(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := readCatalog(strings.NewReader(string(b)), p)
		if err != nil {
			return
		}
		assertInert(t, c, p)
	})
}

// TestInjection splices hostile text into every string of a valid catalog, at every
// position class. A mutation either gets rejected or stays inert.
func TestInjection(t *testing.T) {
	p := testPolicy(t)
	hostile := []string{"\n", "\r", "\x00", " ", "\t", "\"", "'", "\\", "\\\n", "<", ">", "#", "%{ENV:X}", "${X}", "|", "/../", "%2f", "..", "\nRequire all granted\n", "></Location>\n<Location />", "\u2028", "\u0130", "ſ", ":", "@", "?", "*", "~"}
	base := []app{
		{Name: "wiki", Provider: "entra", Upstream: "wiki", Host: "wiki.entra.localhost", Require: require{Tenant: labTenant, Groups: []string{groupA}}, UnknownUsers: "deny"},
		{Name: "reports", Provider: "google", Upstream: "reports", Path: "/reports/", Require: require{Domain: "studio.example"}, UnknownUsers: "deny"},
	}
	random := rand.New(rand.NewPCG(1, 2))
	tried, accepted := 0, 0
	for _, seed := range base {
		for field := range 9 {
			for _, h := range hostile {
				for position := range 4 {
					a := seed
					a.Require.Groups = slices.Clone(seed.Require.Groups)
					fields := []*string{&a.Name, &a.Provider, &a.Upstream, &a.Path, &a.Host, &a.Require.Domain, &a.Require.Tenant, &a.UnknownUsers}
					if len(a.Require.Groups) > 0 {
						fields = append(fields, &a.Require.Groups[0])
					}
					if field >= len(fields) {
						continue
					}
					v := fields[field]
					at := []int{0, len(*v), len(*v) / 2, random.IntN(len(*v) + 1)}[position]
					*v = (*v)[:at] + h + (*v)[at:]
					raw, err := json.Marshal(catalog{Apps: []app{a}})
					if err != nil {
						continue
					}
					tried++
					if c, err := readCatalog(strings.NewReader(string(raw)), p); err == nil {
						accepted++
						assertInert(t, c, p)
					}
				}
			}
		}
	}
	if tried < 1500 || accepted != 0 {
		t.Fatalf("%d of %d hostile values accepted", accepted, tried)
	}
	t.Logf("%d hostile values rejected", tried)
}

func randomCatalog(random *rand.Rand, p *policy, n int) *catalog {
	word := func() string {
		b := []byte{byte('a' + random.IntN(26))}
		for range random.IntN(20) {
			b = append(b, "abcdefghijklmnopqrstuvwxyz0123456789-"[random.IntN(37)])
		}
		return string(b)
	}
	c := &catalog{}
	for i := range n {
		a := app{Name: fmt.Sprintf("%.24s-%d", word(), i), Provider: "entra", Upstream: "wiki", Require: require{Tenant: labTenant}}
		if random.IntN(3) == 0 {
			a.Provider, a.Upstream, a.Require = "google", "reports", require{Domain: "studio.example"}
		}
		if random.IntN(2) == 0 {
			a.Host = a.Name + p.Providers[a.Provider].HostSuffix
		} else {
			a.Path = "/" + a.Name + "/"
		}
		for range random.IntN(4) {
			if a.Provider == "entra" {
				a.Require.Groups = append(a.Require.Groups, fmt.Sprintf("%08x-0000-4000-8000-%012x", random.Uint32(), random.Uint32()))
			}
		}
		c.Apps = append(c.Apps, a)
	}
	return c
}

// TestValidCatalogs checks the other direction: valid input is not rejected.
// Inside the image, REAL_APACHE makes Apache parse every result as well.
func TestValidCatalogs(t *testing.T) {
	p := testPolicy(t)
	random := rand.New(rand.NewPCG(3, 4))
	server := os.Getenv("REAL_APACHE")
	if server != "" {
		if err := prepare(p, func(string) (string, error) { return "synthetic-lab-value", nil }); err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(dir)
	}
	files := 0
	for round := range 40 {
		c := randomCatalog(random, p, 1+random.IntN(maxApps))
		if err := c.check(p); err != nil {
			t.Fatal(err)
		}
		assertInert(t, c, p)
		if server != "" {
			files++
			file := filepath.Join(t.TempDir(), "apache.conf")
			if err := os.WriteFile(file, []byte(render(c, p, "g")), 0600); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command(server, "-t", "-f", file).CombinedOutput(); err != nil {
				t.Fatalf("round %d: %s", round, out)
			}
		}
	}
	t.Logf("apache2 -t accepted %d of %d generated configurations", files, 40)
}
