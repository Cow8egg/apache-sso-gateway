# Design

```mermaid
flowchart LR
  B[Browser] -->|HTTPS or loopback| A
  subgraph gateway container
    A["Apache + mod_auth_openidc<br/>login, session, claims policy"] -->|private socket<br/>verified claims| G["Boundary, Go<br/>repeats policy, maps account,<br/>filters headers and cookies"]
    J[("Account journal<br/>issuer + subject")] --- G
    C[catalog.json] --> V["Validate, render, apache2 -t,<br/>diff, switch, confirm"] --> A
  end
  A <-->|authorization code + PKCE| I["Google Workspace<br/>or Microsoft Entra"]
  G -->|one identity header| L[Legacy app]
```

## Two documents, two owners

The operator owns `policy.json`: providers, the upstream allowlist and limits. Service teams own `catalog.json`. A catalog entry can only narrow what the policy already allows. Both are strict JSON: unknown, duplicate or differently cased members, invalid UTF-8 and trailing data are errors. Each is at most 64 KiB.

| Catalog field | Rule |
| --- | --- |
| `name` | Unique lower-case label, at most 31 characters |
| `provider` | Name of a provider in the policy |
| `upstream` | Name of an upstream in the policy, never an address. The upstream fixes its provider |
| `host` or `path` | Exactly one. A host is one label plus the provider's `host_suffix`. A path has one to three lower-case segments and may not overlap another app |
| `require.domain` | Google: a Workspace domain listed in the policy |
| `require.tenant` | Entra: the tenant in the policy |
| `require.groups` | Entra only: group object IDs, any of which grants access. If the upstream lists groups, required and limited to those |
| `unknown_users` | `deny` (default) or `provision`, if the upstream sets `allow_provision` |

| Policy field | Rule |
| --- | --- |
| `providers.*.public_url` | `https://host`, used by path apps. TLS ends at a trusted proxy in front |
| `providers.*.host_suffix` | Such as `.apps.example.com`. Omit it to forbid host apps |
| `upstreams.*.url` | `http(s)://host[:port]` or `unix:/path` |
| `upstreams.*.identity_header` | The one header the app trusts, for example `X-Remote-User` |
| `upstreams.*.accounts` | Account namespace. Apps that share a user table share a namespace |
| `limits` | `max_body_mb` 16, `response_timeout_s` 30 and `max_stream_minutes` 60 by default |

Prefer `host`. Apps under a shared host also share a browser origin, so script in one can act on another, and absolute links inside HTML are not rewritten.

## Why a catalog cannot inject configuration

Every string matches an anchored pattern without spaces, quotes, backslashes or control characters before the renderer sees it. The renderer is a pure function. The test suite checks the property instead of a list of bad strings: whatever input is accepted must render to exactly the same directive structure as a catalog made of constants. A fuzzer feeds arbitrary bytes, another test splices 28 hostile fragments into every field, and random valid catalogs must pass `apache2 -t` inside the image.

An upstream address is checked twice. The policy refuses literal loopback, link-local, multicast and known cloud metadata addresses. The dialer repeats that on the address DNS returned, so a name that later resolves to a metadata service fails with 502. Private networks are allowed, because legacy apps live there. Limiting which internal hosts exist in the policy is the operator's job.

## Identity

| Provider | Issuer | Subject |
| --- | --- | --- |
| Google | `https://accounts.google.com` | `sub` |
| Entra | tenant-specific v2 issuer | `tid/oid` |
| IAP | `https://cloud.google.com/iap` | assertion `sub` |

Apache requires the issuer, domain or tenant, and groups. It then passes verified claims to the boundary, which checks them again against the live catalog. A rendering mistake in one is caught by the other. The email claim is not passed on, so no later step can match on it.

The account store is an append-only file. Each line names the operator, a reason, the account before and after, and the hash of the previous line. Writers hold a file lock across read, check and append, which makes every change a compare-and-swap. These are conflicts and change nothing:

- linking an identity that already has another account, unless `--replace` names the current one
- linking an account that another identity holds, compared without case, unless `--share` is given
- reverting a change after somebody changed the same link again
- reverting an unlink after the account went to someone else

A torn last line after a crash is ignored and then overwritten. Any other damage stops all mapped traffic with 503. The hash chain shows edits, not a complete rewrite by somebody with write access. Store the head hash from `gateway accounts verify` elsewhere if that matters. `--by` is what the operator typed, not an authenticated name.

## Requests

The boundary forwards all methods except CONNECT and TRACE, plus bodies, query strings, streams and WebSocket. It handles these cases explicitly:

- **Identity headers.** Known identity and forwarding headers are removed, then exactly one is set. Header names with anything but letters, digits and hyphens are dropped, because CGI, WSGI and PHP turn `X_User` and `X-User` into the same variable. `Authorization` is removed too, so apps with their own Basic or bearer login do not work behind the gateway.
- **Hop-by-hop headers.** They are removed before the identity header is set, so `Connection: X-User` cannot delete it.
- **Cookies.** The app sees its own cookies and never the gateway's. It cannot set a cookie with a gateway name. `Domain` is removed, `Path` stays below the app's prefix and `Secure` is added on HTTPS.
- **Redirects.** `Location` values that name the private address are mapped to the public one.
- **WebSocket.** The handshake needs the app's exact `Origin`.
- **Open connections.** Every two seconds, long requests are checked again. Unlinking an account or removing an app ends them.
- **Caching.** `public` becomes `private`, and responses without a policy become `no-store`.

Encoded slashes return 404. A form sent after the session expired loses its body, because the browser first has to sign in again. Each open stream occupies an Apache thread: the shipped limit is 256.

## Changing configuration

A generation is a directory with the Apache file and its catalog, named after its content hash. The `live` symlink selects one.

1. Validate the catalog and render a new generation.
2. Run `apache2 -t` on it and print the diff. `preview` stops here.
3. Rename the symlink and send a graceful reload.
4. Ask a loopback listener which generation answers, until five new connections in a row report the new one.
5. Save the catalog on the durable volume.

If step 3, 4 or 5 fails, the symlink returns to the old generation, Apache is reloaded again and the command exits 1. If Apache dies, a supervisor clears its process group and starts whatever is live. Sessions are kept in encrypted files, so a reload signs nobody out. They are lost when the container restarts.
