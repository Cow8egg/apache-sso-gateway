# Optional provider checks

These are **unexecuted live acceptance tests**. The offline checks run the same Apache configuration renderer on [the example site](../examples/site), test both challenge shapes and verify locally signed IAP assertions. They cannot establish that an external directory permits sign-in.

Use an isolated test tenant, a short-lived test registration and a dedicated HTTPS hostname per profile. Obtain approval for any paid infrastructure. Never use the synthetic lab chooser, loopback HTTP callbacks or personal browser sessions for deployment.

## Common deployment contract

Run the image with `serve`. One gateway serves any number of Google and Entra apps. Start from [the example site](../examples/site): copy both files, edit them and validate the result without a network or credentials:

```sh
docker run --rm --network none --tmpfs /tmp:mode=1777 -v "$PWD/my-site:/etc/gateway:ro" apache-sso-gateway:local check
```

The output lists the exact callback URL to register for each app. Path apps share one callback per provider. Each host app has its own, always `https://HOST/_gateway/callback`.

Deploy the reviewed image by digest behind a private ingress. Keep a single replica with a read-only root filesystem, a fresh memory volume at `/tmp`, a durable volume at `/var/lib/gateway`, UID/GID 33, no extra capabilities and no Kubernetes API token. The gateway needs a trusted TLS endpoint on 443 that preserves the Host header, drops client forwarding headers, does not log query strings and forwards only to the private backend. Apache assumes that every request passed this endpoint. Block direct backend access. Restrict outbound access to the providers and to the upstreams in the policy.

Mount each OAuth client secret at `/run/policy/PROVIDER-secret` read-only for UID 33, where PROVIDER is its name in the policy. It has 12-512 ASCII letters, digits or `._~-` and an optional final newline. Never pass it in arguments, environment variables, a catalog, an image or a plan. Use a separate machine identity for secret delivery. Restart after rotation.

Both providers use the authorization code flow, S256 PKCE and a confidential web client. The module validates tokens. TLS verification stays enabled. Unknown users are refused until an operator links them, see [operations](operations.md).

## Direct Google sign-in

1. Configure the OAuth consent screen and Google web client for the test organization. The gateway discovers Google metadata at the accounts.google.com issuer. It requires the returned `hd` and uses `sub` as the stable subject. See [Google OIDC claims](https://developers.google.com/identity/openid-connect/openid-connect).
2. On the deployed endpoint run `node provider-check.mjs google HOST DOMAIN CLIENT_ID /reports/`. This sends one anonymous request and validates the authorization host, client, callback and PKCE challenge without following redirects or printing the URL.
3. In a separate test browser, open the app and sign in. Expect a refusal with a reference. Link it and reload. Try an outside account: it must fail before reaching the app. An external account may be refused at consent before Apache sees it.

Google ID tokens carry no group claim. A catalog that asks for groups on a Google app is rejected instead of ignored.

## Federated Entra sign-in

1. Register a single-tenant web app. Use a test domain already federated with the organization's upstream identity system. The gateway uses the tenant-specific v2 discovery endpoint. A managed-only tenant cannot prove upstream federation. Check [Microsoft's guidance on tenant and object IDs](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference).
2. For `require.groups`, add the groups claim to the ID token with group object IDs. Entra leaves the claim out for users in more than 200 groups. Those users are then refused. Assign groups to the application to keep the list short.
3. Run `node provider-check.mjs entra HOST TENANT CLIENT_ID`. Verify the redirect names the exact tenant.
4. Sign in through the configured home identity provider in a new test browser. Verify the federation step in the authorized directory sign-in audit, then link the reference. Repeat with an unapproved tenant and with a user outside the group. Neither should reach the app. A guest represented by a local directory object needs separate guest policy if guests are prohibited.

## Separate Google IAP path

Use an IAP-enabled HTTPS load balancer with a dedicated global backend service. Run the image with argument `iap` on private port 8080. Grant IAP access only to the test group. Restrict backend traffic to the trusted ingress and configure infrastructure health checks separately from the protected landing page. Provide `IAP_AUDIENCE` as `/projects/PROJECT_NUMBER/global/backendServices/SERVICE_ID`, `PUBLIC_HOST` as the external hostname and `IAP_UPSTREAM` as the name of one upstream in `/etc/gateway/policy.json`. This mode has no Apache login, catalog, issuer chooser or OIDC client secret. It does use the same account journal, proxy and header rules. Unknown subjects are always refused. Link one with its complete assertion subject: `gateway accounts link --app UPSTREAM --subject accounts.google.com:123 --account USER --by … --reason …`.

The [IAP boundary](../iap.go) accepts one signed assertion. It verifies ES256 using the selected key from Google's fixed HTTPS key endpoint, issuer, audience, subject, issuance and expiry. It allows 30 seconds of skew and caps validity at 660 seconds. Keys stay in memory for five minutes. Unknown keys fail closed until refresh. A failed refresh pauses new fetch attempts for ten seconds. A valid assertion may be replayed within its validity window, so keep the backend private and avoid recording headers. See [Google's signed header requirements](https://docs.cloud.google.com/iap/docs/signed-headers-howto).

Open the HTTPS root through IAP as a linked test principal and expect the app. Check a denied principal and verify that the backend cannot be reached directly from outside the ingress. The [offline handler test](../main_test.go) also presents plain email alone, duplicate assertions, incorrect signatures and expired assertions. It exercises a different trust boundary from the Apache challenge tests.

After each exercise remove the test route, access grants, web client and secret version, and retire any paid resources. Retain only status codes, test categories and timing. Never export callback traces or directory records.
