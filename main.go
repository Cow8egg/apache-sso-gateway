// Command gateway validates a closed service catalog and operates a disposable Apache lab.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const dir = "/tmp/sso/"
const usage = `gateway lab                  serve the synthetic Google and Entra lab
gateway preview < team.csv   syntax-check and print the Apache route diff inside the lab
gateway apply < team.csv     check, atomically install and request a graceful reload
gateway link | unlink        change the explicit synthetic account mapping
gateway google | entra       serve one live profile with operator-mounted settings
gateway check-providers      syntax-check both profiles offline
gateway iap                  run the separate IAP assertion boundary (see docs/providers.md)
Catalog rows: reports,google or orders,entra. Use the complete desired set. Exit 0 on success, 1 on error.`

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "help") {
		fmt.Println(usage)
		return
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(1)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(cmd string) error {
	if cmd == "lab" || cmd == "preview" || cmd == "apply" {
		if err := ports(os.Getenv("LAB_PORT")); err != nil {
			return err
		}
	}

	switch cmd {
	case "google", "entra", "check-providers":
		return live(cmd)
	case "lab":
		return lab()
	case "iap":
		return iapServer()
	case "link":
		return os.WriteFile(dir+"mapped", nil, 0600)
	case "unlink":
		return os.Remove(dir + "mapped")
	case "apply", "preview":
		rows, err := catalog(os.Stdin)
		if err != nil {
			return err
		}
		return install(rows, cmd == "apply", false)
	default:
		return errors.New(usage)
	}
}

// Each approved app has one minimum policy. No free-form paths or hostnames.
func catalog(r io.Reader) ([]string, error) {
	b, err := io.ReadAll(io.LimitReader(r, 257))
	if err != nil || len(b) > 256 {
		return nil, errors.New("catalog read failed or exceeds 256 bytes")
	}
	rows := strings.Split(strings.TrimSuffix(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n"), "\n")
	slices.Sort(rows)
	for i, row := range rows {
		if row != "reports,google" && row != "orders,entra" || i > 0 && row == rows[i-1] {
			return nil, errors.New("catalog rejected: use each approved app and provider pair at most once")
		}
	}
	return rows, nil
}

type provider struct{ name, port, claim, required string }

var providers = []provider{{"google", "18080", "sub", "hd:studio.example"}, {"entra", "18081", "oid", "tid:tenant-a"}}

func ports(raw string) error {
	if raw == "" {
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1024 || n > 65534 || strconv.Itoa(n) != raw {
		return errors.New("LAB_PORT must be 1024 through 65534")
	}
	providers[0].port = raw
	providers[1].port = strconv.Itoa(n + 1)
	return nil
}
func (p provider) base() string { return "http://127.0.0.1:" + p.port }

func routes(rows []string, policy *profile) string {
	var b strings.Builder
	for _, p := range providers {
		if policy != nil && policy.provider != p.name {
			continue
		}
		fmt.Fprintf(&b, "<VirtualHost *:%s>\n", p.port)
		if policy != nil {
			b.WriteString(policy.settings())
		} else {
			fmt.Fprintf(&b, `ServerName 127.0.0.1:%[1]s
OIDCProviderIssuer %[2]s
OIDCProviderAuthorizationEndpoint %[2]s/id/authorize
OIDCProviderTokenEndpoint %[2]s/id/token
OIDCProviderJwksUri %[2]s/id/keys
OIDCClientID desk
Include /tmp/sso/%[3]s.secret
OIDCRedirectURI %[2]s/callback
OIDCRedirectURLsAllowed ^http://127[.]0[.]0[.]1:%[1]s/(reports/|orders/|signed-out)$
OIDCDefaultLoggedOutURL %[2]s/signed-out
OIDCSessionInactivityTimeout 10
OIDCCookie session_%[3]s
ProxyPass /id/ unix:/tmp/sso/%[3]s.id|http://%[3]s-id.internal/
<Location /id/>
 Require all granted
</Location>
<Location /signed-out>
 ForceType text/plain
 Require all granted
</Location>
`, p.port, p.base(), p.name)
		}
		fmt.Fprintf(&b, `OIDCPKCEMethod S256
OIDCRemoteUserClaim %s
OIDCPassClaimsAs none
OIDCPassAccessToken Off
OIDCUnAutzAction 403
RequestHeader unset X-Gateway-Subject early
<Location /callback>
 AuthType openid-connect
 Require valid-user
</Location>
`, p.claim)
		for _, row := range rows {
			app, id, _ := strings.Cut(row, ",")
			if id != p.name {
				continue
			}
			require := "Require claim " + p.required
			if policy != nil {
				require = "Require claim " + policy.claim()
			}
			fmt.Fprintf(&b, `<Location /%[1]s/>
 AuthType openid-connect
 %[2]s
 AuthzSendForbiddenOnFailure On
 RequestHeader set X-Gateway-Subject "expr=%%{REMOTE_USER}"
 RequestHeader unset Cookie
 RequestHeader unset Authorization
 ProxyPass unix:%[3]s%[1]s.sock|http://%[1]s.internal/
</Location>
`, app, require, dir)
		}
		b.WriteString("</VirtualHost>\n")
	}
	return b.String()
}

const baseConfig = `ServerRoot /etc/apache2
Include mods-enabled/*.load
Include mods-enabled/reqtimeout.conf
ServerName 127.0.0.1
UseCanonicalName On
ServerTokens Prod
ServerSignature Off
Timeout 8
PidFile /tmp/sso/httpd.pid
DefaultRuntimeDir /tmp/sso
TypesConfig /etc/mime.types
ErrorLog /dev/null
LogLevel warn
StartServers 2
ServerLimit 3
ThreadsPerChild 16
MinSpareThreads 8
MaxSpareThreads 32
MaxRequestWorkers 48
OIDCCacheShmMax 512
User www-data
Group www-data
Listen 18080
Listen 18081
DocumentRoot /tmp/sso/public
<Directory />
 Require all denied
</Directory>
Header always set Cache-Control "no-store"
Header always set Referrer-Policy "no-referrer"
Header always set X-Content-Type-Options "nosniff"
`

func install(rows []string, apply, initial bool) error {
	lock, err := os.OpenFile(dir+"lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another update in progress")
	}
	live := dir + "live.conf"
	next := dir + "next.conf"
	old, err := os.ReadFile(live)
	if !initial && err != nil {
		return err
	}
	if !initial && !strings.Contains(string(old), "Include /tmp/sso/google.secret") {
		return errors.New("updates require a running lab")
	}
	config := strings.NewReplacer("18080", providers[0].port, "18081", providers[1].port).Replace(baseConfig) + routes(rows, nil)
	if err = os.WriteFile(next, []byte(config), 0600); err != nil {
		return err
	}
	defer os.Remove(next)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	check := exec.CommandContext(ctx, "apache2", "-t", "-f", next)
	if err = check.Run(); err != nil {
		return errors.New("apache2 -t failed, active configuration retained")
	}
	if initial {
		return os.Rename(next, live)
	}
	diff := exec.CommandContext(ctx, "diff", "-U0", live, next)
	diff.Stdout = os.Stdout
	if err = diff.Run(); err != nil && (diff.ProcessState == nil || diff.ProcessState.ExitCode() != 1) {
		return errors.New("preview failed")
	}
	if !apply || string(old) == config {
		return nil
	}
	pid, err := os.ReadFile(dir + "httpd.pid")
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(pid)))
	if err != nil || n < 2 {
		return errors.New("invalid Apache process")
	}
	if err = os.Rename(next, live); err != nil {
		return err
	}
	if err = syscall.Kill(n, syscall.SIGUSR1); err != nil {
		if os.WriteFile(live, old, 0600) != nil {
			return errors.New("reload and restore failed, recreate lab")
		}
		return errors.New("reload signal failed, file restored")
	}
	return nil
}

func lab() error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	if err := os.Mkdir(dir+"public", 0700); err != nil {
		return err
	}
	if err := os.WriteFile(dir+"public/signed-out", []byte("Session closed"), 0600); err != nil {
		return err
	}
	for _, p := range providers {
		if err := startIssuer(p); err != nil {
			return err
		}
	}
	if err := apps(); err != nil {
		return err
	}
	if err := install([]string{"reports,google"}, true, true); err != nil {
		return err
	}
	return serveApache()
}
func serveApache() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(ctx, "apache2", "-DFOREGROUND", "-f", dir+"live.conf")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil && ctx.Err() == nil {
		return errors.New("Apache failed, check port availability and tmpfs")
	}
	return nil
}
