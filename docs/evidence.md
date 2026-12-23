# What the drill measured

Local observations from 23 December 2026 on an ARM64 Mac with a Linux Docker VM, Ubuntu 26.04, Apache 2.4.66, mod_auth_openidc 2.4.18.1, Chrome 159, Node 24 and Go 1.27.5. The Kubernetes run used kind 0.33 and Kubernetes 1.37. The same [browser test](../browser.mjs) ran against each environment.

| Run | Preview through first login challenge | Script through cleanup |
| --- | ---: | ---: |
| Docker with a package layer rebuild | 177 ms | 49 s |
| Docker with warm image layers | 231 ms | 18 s |
| kind with a shared build lock wait | 356 ms | 85 s |

These are single observations. Each run takes one command after prerequisites. The full script timer includes setup, browser checks, a 12-second inactivity wait and cleanup. The inner timer includes CLI startup, a read-only preview, a baseline request, apply, reload polling and clock reads. Docker had cached base layers. The kind run started while the Docker build was active. These measurements do not estimate directory latency or predict production performance.

## The change

Before onboarding, anonymous navigation to Orders returned 403. Preview left it at 403. Applying the same catalog changed it to an HTTP 302 login challenge. This is the complete added block from the preview.

```diff
+<Location /orders/>
+ AuthType openid-connect
+ Require claim tid:tenant-a
+ AuthzSendForbiddenOnFailure On
+ RequestHeader set X-Gateway-Subject "expr=%{REMOTE_USER}"
+ RequestHeader unset Cookie
+ RequestHeader unset Authorization
+ ProxyPass unix:/tmp/sso/orders.sock|http://orders.internal/
+</Location>
```

The drill submitted a disallowed upstream. It then withheld one required include before a second apply. Both operations failed. After the include was restored, the live file checksum matched the original. No manual intervention or rollback was needed for either rejection. A socket check and anonymous probes for both origin names on both ports confirmed that neither app had an exposed origin route.

## Sanitized failure and recovery trace

The following lines combine CLI output, an HTTP callback check and Chrome status and page assertions. Only synthetic account labels are retained. The test deliberately sent forged identity headers on browser requests.

```text
catalog rejected: use each approved app and provider pair at most once
apache2 -t failed, active configuration retained
Rejected catalog left live file unchanged, origins use private sockets
Foreign callback rejected 400
Google member 200 reports | account=local-17
Logout returned to login
Google renamed 200 account=local-17
Google guest 403 Forbidden
Entra guest 403 Forbidden
Entra unmapped 403 No account mapping
Entra member 200 orders | account=local-92
Explicit migration 92 -> 17 -> 92
Google outage 503 Synthetic outage
Google rotate 200 account=local-17
Expired session returned to login
```

The Entra guest keeps the approved object ID and changes only the tenant. The unmapped colleague belongs to the right tenant and presents a forged header naming the approved object. Both attempts fail. The outage is one authorization request returning 503. A new login then succeeds with a changed signing key ID. The drill does not measure a prolonged outage, a revoked session or a distributed key rollover.

A concurrency test initially hit a race during Docker image export. After serializing image builds, two simultaneous Ubuntu-based Docker drills on different loopback pairs both exited 0 in 18 and 23 seconds. The kind cluster was deleted and no named lab containers remained. A separate interactive run verified CLI help, preview, apply, rejection, link, unlink, route rollback and Ctrl+C cleanup. Docker image layers remained cached.

## Independent checks

- The [Go tests](../main_test.go) passed with the race detector. The IAP handler accepted the valid and bounded-skew assertions and rejected eleven negative cases, including email-only access and an invalid signature. Exactly two requests reached the test transport.
- [Seven isolated mutations](../ci/mutations.sh) each failed the expected test. They loosened the catalog, changed the required Workspace domain, changed the tenant, permitted code reuse, removed audience validation, extended assertion validity and copied inbound headers. The unchanged suite then passed.
- Both opt-in profiles passed `apache2 -t` with networking disabled. Two offline challenge contracts passed. Direct Google sign-in, upstream Entra federation and a managed IAP deployment have **not** been exercised. See [the provider checks](providers.md).
