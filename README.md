# Apache SSO Gateway

Teams can put legacy websites behind Google or Microsoft sign-in without rewriting each app. The gateway checks who gets in and prevents two people with the same email from being silently treated as one account.

In a Chrome drill, two synthetic identities shared `alex@studio.example`. The accounts stayed separate until an operator linked them. Reversing the link restored the original account on the next request.

| Browser action | Reports · Google | Orders · Entra |
| --- | --- | --- |
| Sign in with the same email | 200 · local-17 | 200 · local-92 |
| Change email, keep subject | 200 · local-17 | — |
| Change domain or tenant, keep ID | 403 | 403 |
| Approve migration, then roll back | local-17 | local-17 → local-92 |

## Run the drill

Use Bash, curl, Docker with Linux containers, Node.js 22+ and Chrome on macOS or Linux. Set `CHROME` to an executable path if it isn't in the normal macOS location or on PATH as `google-chrome`. The first image build downloads Ubuntu packages and the pinned Go toolchain and dependency. The identity drill runs locally with disposable keys and no cloud credentials.

```sh
bash demo.sh
```

Look for this sequence. The first two failures are intentional. The script compares the active configuration before and after the failures, then checks the apps in a fresh Chrome profile.

```text
catalog rejected: use each approved app and provider pair at most once
apache2 -t failed, active configuration retained
Rejected catalog left live file unchanged, origins use private sockets
...
Explicit migration 92 -> 17 -> 92
Google outage 503 Synthetic outage
Google rotate 200 account=local-17
Expired session returned to login
```

In one [measured run](docs/evidence.md), onboarding took **177 ms** from preview to the first login challenge. This excludes build time and interactive sign-in. Both issuer endpoints were local.

## How onboarding works

```text
catalog → Go validation → Apache syntax check → diff → atomic replace + graceful reload
                                                           │
Chrome ↔ Apache + mod_auth_openidc ↔ issuer                  │
                │ verified subject and app-specific policy ←┘
                └→ private socket → account mapping → private socket → legacy app
```

The [initial catalog](examples/start.csv) allows Reports. Adding one line, `orders,entra`, produces [the two-service catalog](examples/team.csv). Each pair selects a fixed upstream and a required claim. A team cannot paste proxy directives or choose a weaker policy. The operator owns the catalog deployment and migration controls.

Google access requires the signed Workspace domain and uses `sub`. Entra access requires the configured tenant and uses `oid`. Matching email addresses would conflate unrelated identities and break renames. Each origin receives a fresh request with one derived identity header. The example apps only implement a read-only landing page.

## Other entry points

| Command | Purpose |
| --- | --- |
| `bash demo.sh serve` | Keep a synthetic lab open. Follow the printed URL and [operator steps](docs/operations.md). Stop with Ctrl+C. |
| `bash demo.sh kind` | Repeat the drill on a disposable Kubernetes cluster. Requires kind and kubectl. |
| `bash check.sh` | Run both CI systems' local checks, including Chrome. Also requires Go 1.27.5, a C compiler and Git. |
| `bash ci/mutations.sh` | Break seven guarantees in temporary copies and require the expected tests to fail. |

[Google, Entra and IAP profiles](docs/providers.md) are separate, opt-in paths. The local tests cover Apache syntax, provider-shaped contracts and signed assertions. Live sign-in and cloud routing need independent verification.

## Troubleshooting and cleanup

- **Port busy** — Set `LAB_PORT` to the first of two free adjacent ports, for example 28080. Automated runs choose a random pair. Interactive mode defaults to 18080 and 18081.
- **Chrome timeout** — Check the executable and run as a regular account with browser sandbox support. A headless profile needs a writable temporary directory.
- **Build or readiness failure** — Check the Docker context, available disk and [package pin instructions](docs/operations.md). The script exits nonzero and removes its container or kind cluster, temporary kubeconfig and browser profile. The built image and build cache remain available for reuse.

The synthetic account chooser is deliberately unauthenticated. Keep this lab on a trusted, single-operator machine. It cannot establish the security of a live directory, ingress or production migration process.
