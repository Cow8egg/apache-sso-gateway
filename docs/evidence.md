# Measurements and test record

Local runs from 23 December 2026 on an ARM64 Mac with a Linux Docker VM that other workloads shared: Ubuntu 26.04, Apache 2.4.66, mod_auth_openidc 2.4.18.1, Gitea 28.5.0, Chrome 159, Node 26, Go 1.27.5, kind 0.33 with Kubernetes 1.37. CI repeats both runs on Linux amd64.

| | Docker | kind |
| --- | ---: | ---: |
| Gitea onboarding, median of 5 | 206 ms | 681 ms |
| Gitea onboarding, range | 197-232 ms | 528-806 ms |
| POSTs during four reloads, failed | 880, 0 | 8, 0 |
| First event of a 1.2 s stream | 4 ms | 6 ms |
| Whole script including cleanup | 41 s | 142 s |

Onboarding is timed from the start of `gateway preview` to the first HTTP 302 login challenge for the new host. It includes both commands, `apache2 -t` twice, the graceful reload and its confirmation. It excludes writing the catalog entry, the operator's one-time policy entry for Gitea, registering a callback with a real provider and the interactive login. Timing depends on load: earlier Docker runs on the same busy machine had medians from 285 to 991 ms. In kind, every command passes through `kubectl exec` and every request through a port-forward, which also explains the low request count.

## What each part shows

**Change control** ([demo.sh](../demo.sh)). Before onboarding, Gitea's host answers 403, and preview leaves it there. Four failures then leave the live file's checksum unchanged:

```text
catalog rejected: orders: upstream must be a name the operator allowed: [gitea orders reports]
apache2 -t failed, active configuration retained
reload not confirmed within 5s. Previous configuration restored and serving
Rejected catalog, failed check, ignored reload and killed Apache all kept the same live file. Rollback works both ways
```

The first is a metadata address as upstream. For the second, a required include is missing. For the third, the Apache parent is stopped with SIGSTOP, so the check passes but the reload never happens. For the fourth, it is killed with SIGKILL and the supervisor restarts it.

**Raw HTTP** ([wire.mjs](../wire.mjs)) sends what a browser cannot, with a valid session:

```text
20 forged header lines: app saw account=local-17 and only its own cookie
Connection header cannot remove or replace a verified claim
6 request smuggling attempts never reached the app
Path tricks and unknown Host refused
A session replayed at another provider or a stricter app is refused
PUT 1.5 MiB intact, over 2 MiB refused, silent app 504
First streamed event after 4 ms, before the response ended
WebSocket works from the app's own origin, 403 from another
4 reloads under load: 880 POSTs meanwhile, 0 failed, session kept
```

The test app joins colliding header names the way CGI does, so one leaked variant would change the account it prints.

**Chrome** ([browser.mjs](../browser.mjs)) sends forged identity headers on every request:

```text
Google renamed 200 account=local-17
Google guest 403 Forbidden
Entra guest 403 Forbidden
Entra unmapped 403 No account mapping
Entra member 200 orders | account=local-92
Silent merge into local-17 refused
Explicit migration 92 -> 17 -> 92
Form POST, redirect and app cookie work under /reports/
WebSocket account=local-17,ping
Gitea nogroup 403 Forbidden
Gitea member 403 No account mapping
Gitea: repository and issue created by POST as alex
Google outage 503 Synthetic outage
Google rotate 200 account=local-17
Expired session returned to login
```

The synthetic Google and Entra users share the email `alex@studio.example` and stay separate until an operator confirms the link. "Renamed" changes the email and keeps the subject. The guests keep an approved ID and change only the Workspace domain or tenant. The outage is one failed authorization request, not a long one. The key rotation is a new signing key between two logins.

**Restart.** The container, or the pod in kind, is deleted and recreated. The Gitea route, all account links and the journal's head hash are the same afterwards. In kind, a pod without the gateway label cannot reach Gitea.

**Go tests.** The race detector is on. 1,904 hostile values were rejected, `apache2 -t` accepted 40 of 40 random valid catalogs, and 20 seconds of fuzzing each ran 57,489 catalog and 1,328,894 header inputs without a finding. Four processes and eight goroutines racing for 50 links produced exactly 50 journal entries.

**Mutations** ([ci/mutations.sh](../ci/mutations.sh)). 30 of 30 were caught by the named test. While writing them, one escaped: no test covered an app that used another provider's upstream. That test now exists.

## Not shown

- Sign-in with a real Google Workspace or Entra tenant, federation, or a managed IAP deployment. The offline checks cover Apache syntax, the shape of the login challenge and signed assertions. See [the provider checks](providers.md).
- Throughput, many simultaneous users or long-running WebSockets.
- More than one gateway replica.

The picture in the README combines two Chrome captures and the command output of one such run, typeset for legibility.
