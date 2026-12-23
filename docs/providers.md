# Optional provider checks

These are **unexecuted live acceptance tests**. The offline checks run the same Apache configuration renderer with synthetic inputs, test both challenge shapes and verify locally signed IAP assertions. They cannot establish that an external directory permits sign-in.

Use an isolated test tenant, a short-lived test registration and a dedicated HTTPS hostname per profile. Obtain approval for any paid infrastructure. Never use the synthetic lab chooser, loopback HTTP callbacks or personal browser sessions for deployment.

## Common deployment contract

The container entrypoint is `gateway`. Override the default argument with exactly one of `google`, `entra` or `iap`. Each mode runs only its own test origin. Deploy the reviewed image by digest behind a private ingress. Keep a single replica with a read-only root filesystem, a fresh memory volume at `/tmp`, UID/GID 33, no extra capabilities and no Kubernetes API token. The live OIDC profiles require a trusted TLS endpoint on 443 that preserves the exact configured Host, drops client forwarding headers, rejects other hosts, does not log query strings and forwards only to the private backend. Apache assumes that every request reaching it passed this endpoint. Block direct backend access. Restrict outbound access to necessary provider discovery, key, token and userinfo endpoints.

OIDC profiles take four configuration variables and one secret file. The deployment identity should use workload federation with the selected project, repository and protected environment restricted by policy. Use a separate machine identity for secret delivery. Mount the OAuth client secret at `/run/policy/client-secret` read-only for UID 33, with 12–512 ASCII letters, digits or `._~-` and an optional final newline. Never pass it in arguments, environment variables, a catalog, an image or a plan. Restart after rotation. Sessions are intentionally process-local and lost on restart.

| Input | Google Workspace | Microsoft Entra ID |
| --- | --- | --- |
| Container argument | `google` | `entra` |
| Private port | 18080 | 18081 |
| PUBLIC_HOST | exact external reports hostname | exact external orders hostname |
| ORGANIZATION | verified Workspace domain | lower-case tenant UUID |
| CLIENT_ID | OAuth web application client ID | lower-case application UUID |
| ALLOWED_SUBJECT | approved Google `sub` | approved tenant-local `oid` UUID |
| Path | `/reports/` | `/orders/` |

The accepted identity is a single test principal per deployment. Obtain its stable identifier through an approved provisioning process. Do not copy tokens or directory exports into this checkout. Both OIDC profiles require an exact `https://<PUBLIC_HOST>/callback` registration, authorization code flow, S256 PKCE and a confidential web client. The module handles token validation and caches sessions. TLS verification remains enabled.

## Direct Google sign-in

1. Configure the OAuth consent screen and Google web client for the test organization. The gateway discovers Google metadata at the accounts.google.com issuer. It requires the returned `hd` and checks the stable subject independently. See [Google OIDC claims](https://developers.google.com/identity/openid-connect/openid-connect).
2. On the deployed endpoint run `node provider-check.mjs google "$PUBLIC_HOST" "$ORGANIZATION" "$CLIENT_ID"`. This sends one anonymous request and validates the authorization host, client, callback and PKCE challenge without following redirects or printing the URL.
3. In a separate test browser, open Reports and complete login. Expect `reports | account=local-17`. Try an unapproved subject from the same organization and an outside account. Both must fail before reaching the app. An external account may be refused at consent before Apache sees it.

## Federated Entra sign-in

1. Register a single-tenant web app. Use a test domain already federated with the organization's upstream identity system. This profile uses the tenant-specific v2 discovery endpoint. A managed-only tenant cannot prove upstream federation. Check [Microsoft's guidance on tenant and object IDs](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).
2. Run `node provider-check.mjs entra "$PUBLIC_HOST" "$ORGANIZATION" "$CLIENT_ID"`. Verify the redirect names the exact tenant.
3. Sign in through the configured home identity provider in a new test browser. Verify the federation step in the authorized directory sign-in audit, then expect `orders | account=local-92`. Repeat with an unapproved tenant and a different object from the approved tenant. Neither should reach Orders. A guest represented by a local directory object needs separate guest policy if guests are prohibited.

## Separate Google IAP path

Use an IAP-enabled HTTPS load balancer with a dedicated global backend service. Run the image with argument `iap` on private port 8080. Grant IAP access only to the test group. Restrict backend traffic to the trusted ingress and configure infrastructure health checks separately from the protected landing page. Provide `IAP_AUDIENCE` as `/projects/PROJECT_NUMBER/global/backendServices/SERVICE_ID` and `IAP_SUBJECT` as the complete approved assertion subject. This mode has no Apache login, issuer chooser or OIDC client secret.

The [IAP boundary](../iap.go) accepts one signed assertion. It verifies ES256 using the selected key from Google's fixed HTTPS key endpoint, issuer, audience, subject, issuance and expiry. It allows 30 seconds of skew and caps validity at 660 seconds. Keys stay in memory for five minutes. Unknown keys fail closed until refresh. A failed refresh pauses new fetch attempts for ten seconds. A valid assertion may be replayed within its validity window, so keep the backend private and avoid recording headers. See [Google's signed header requirements](https://docs.cloud.google.com/iap/docs/signed-headers-howto).

Open the HTTPS root through IAP as the approved test principal and expect the Reports response. Check a denied principal and verify that the backend cannot be reached directly from outside the ingress. The [offline handler test](../main_test.go) also presents plain email alone, duplicate assertions, incorrect signatures and expired assertions. It exercises a different trust boundary from the Apache challenge tests.

After each exercise remove the test route, access grants, web client and secret version, and retire any paid resources. Retain only status codes, test categories and timing. Never export callback traces or directory records.
