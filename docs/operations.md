# Operations and trust boundaries

## Try a catalog change

Run `bash demo.sh serve`. Open the printed Reports URL. Selecting Member signs in as a synthetic account. In another terminal in the same checkout, set `LAB` to the printed container name. The catalog is the entire desired state. An omitted service loses its route.

```sh
docker exec "$LAB" gateway --help
docker exec -i "$LAB" gateway preview < examples/team.csv
docker exec -i "$LAB" gateway apply < examples/team.csv
docker exec -i "$LAB" gateway apply < examples/rejected.csv
```

The last command must exit 1. On the second printed port, open `/orders/`. Sign in as Member, run `docker exec "$LAB" gateway link` and refresh. The displayed account changes from local-92 to local-17. Run `docker exec "$LAB" gateway unlink` to reverse it. Restore the original routes with `docker exec -i "$LAB" gateway apply < examples/start.csv`. Stop the first terminal with Ctrl+C.

Preview and apply both accept at most 256 bytes on stdin. The two approved rows may each appear once, in either order. Empty, unknown or duplicate rows fail. CLI success exits 0. Bad input, failed checks or missing runtime state exit 1. The demo wrapper exits 2 for bad arguments and 130 on interruption.

## What changes and what persists

| Boundary | Authority and data |
| --- | --- |
| Catalog | An operator runs the CLI inside the lab. Container exec is privileged operational access and must stay outside the service team's permissions. Review the exact catalog revision before applying. |
| Apache | A nonblocking file lock serializes changes. The CLI runs `apache2 -t` before printing a diff or renaming the candidate. A failed signal restores the previous file. A successful signal only acknowledges a reload request. The drill waits for the actual new route. A process failure after signaling requires recreating the lab. |
| Issuer | The lab uses RSA signing keys generated at startup, one-use codes, S256 PKCE, a nonce, state and an exact callback. The chooser can issue synthetic identities or rotate the signing key. Never route external traffic to it. |
| Apps | Only Apache listens on published ports. The Go adapter and two read-only origins use Unix sockets in a mode-0700 directory. App and provider agree by construction. The adapter does not forward inbound headers or cookies. All processes share a UID, so this does not contain a compromised process. |
| Migration | An operator-controlled flag links just tenant-a/object-8 to local-17. Removing the flag reverses the lookup. No records are copied. For real accounts, require verified ownership of both IDs, an audited approval and an independent plan for any irreversible writes. |
| Retention | Issuer keys, grants and session state are transient. Client and encryption secrets live in mode-0600 files on tmpfs. The browser uses a disposable profile. No raw HAR, callback URLs, credentials, headers or cookies belong in evidence. Apache logging is disabled in this exercise. A production deployment needs redacted audit events. |

The browser and Apache use loopback HTTP in the lab. Image builds reach the registries, Ubuntu archives and Go module services. No identity service outside the lab is needed for the default drill. Chrome background networking is disabled, but this is not a host firewall. The Kubernetes mode uses its own kubeconfig, a single non-root pod, no service-account token, no Service and loopback port forwarding. A kind cluster is a local testing environment. Do not copy the synthetic pod into a shared cluster.

## Recovery

- Restart a lost synthetic lab from the catalog. Sessions, keys and account links are intentionally discarded. If forcibly killed, inspect `docker ps -a` or `kind get clusters` for the specific printed `sso-` name. Remove only that instance. To remove the build tag after all runs, use `docker image rm apache-sso-gateway:local`.
- Concurrent image exports share a temporary build lock per local UID. After a hard kill, a timeout reports the lock path. Verify no build is active before removing that empty directory with `rmdir`.
- A kind port-forward failure can follow a local port collision. Pick a fresh pair. The script waits for both Kubernetes readiness and an actual HTTP redirect.
- The base images and direct packages are pinned. The Ubuntu upgrade step intentionally tracks available transitive security fixes. If archive metadata moves past a pin, refresh it after reviewing the package changelog and repeat the image scan, syntax checks and browser tests. A cached Docker layer can hide archive changes. Check a fresh build before a release.

## Continuous verification

GitHub Actions uses a fresh Ubuntu runner. GitLab expects a disposable Linux amd64 VM runner tagged `isolated-linux-amd64`, with Bash, Node, Chrome, curl, Docker, Go, Git and a C compiler. Use unprivileged repository access, no secrets and no shared Docker daemon. Both run `bash check.sh` and the security gates. The latter require a full clone. Run the independent, more expensive kind drill with kind 0.33 and kubectl 1.38. The local harness uses a pinned Kubernetes 1.37 node image.
