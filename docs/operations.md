# Operations

## Commands

Run these with `docker exec -i CONTAINER` or `kubectl exec -i POD --`. That access is privileged: whoever has it controls routes and accounts.

```sh
gateway check                      # validate /etc/gateway offline
gateway status                     # live generation and routes
gateway preview < catalog.json     # Apache diff, no change
gateway apply < catalog.json       # switch, confirm or roll back
gateway rollback                   # re-apply the previous catalog

gateway accounts pending           # identities that were refused recently
gateway accounts link --app wiki --ref REF --account sam --by you@example.com --reason "ticket 123"
gateway accounts link --app wiki --subject OID --account sam --replace old --by … --reason …
gateway accounts unlink --app wiki --subject OID --account sam --by … --reason …
gateway accounts revert --change 7 --by … --reason …
gateway accounts log               # full history
gateway accounts verify            # check the hash chain, print its head
```

The catalog on standard input is the complete desired state: an app that is missing loses its route. Success exits 0, everything else exits 1 and leaves the live configuration in place. A second change during a running one is refused. A user without a link sees a 12-character reference. Confirm who is on the other end before linking it.

Put `policy.json` and a first `catalog.json` in `/etc/gateway`, and client secrets in `/run/policy/PROVIDER-secret`. After the first apply, the copy in `/var/lib/gateway` wins over the mounted catalog. A policy change needs a restart. If the saved catalog violates the new policy, the gateway refuses to start.

## What persists

| Data | Place | Lifetime |
| --- | --- | --- |
| Account journal, accepted catalog | `/var/lib/gateway` | Volume. Back it up. Needs working `flock`, so use a local or block volume and one replica |
| Generations, sockets, secrets, sessions, pending references | `/tmp/sso`, mode 0700 | Memory, gone after a restart |
| Request log | Standard output | App, account, method, status and duration. No path, query, header, cookie or email |

Apache's own error log is off, because it can contain callback parameters. All processes share one UID, so the private socket does not contain a compromised process.

## Network

Your app must accept connections only from the gateway. Anyone else who can reach it can send the identity header. The Docker lab uses an internal network, and [the Kubernetes example](../pod.yml) a NetworkPolicy that the kind run tests from another pod.

## The lab

`bash demo.sh serve` keeps the lab open and prints its container name. `bash demo.sh try URL HEADER` adds your own app. For an app on your computer, `localhost` is translated to `host.docker.internal`, so it has to listen on more than the loopback interface on Linux.

The sign-in page is a synthetic account chooser without passwords. Never expose it. The lab uses loopback HTTP and prints its two ports. Set `LAB_PORT` to choose the first one.

## Recovery

- **An apply fails.** Read the last line: it says whether the previous configuration is serving. Nothing else is needed unless it says that Apache is not answering, in which case check `gateway status` and restart the container.
- **The journal is damaged.** All mapped apps answer 503. Restore `accounts.jsonl` from a backup and restart. Do not delete it: that would forget every link.
- **The build fails on a package version.** The Dockerfile pins Ubuntu packages. Review the changelog, update the pin, then repeat `bash check.sh`. The upgrade step in the same layer intentionally takes current security fixes.
- **A lab was killed.** Look for the printed `sso-` name in `docker ps -a`, `docker volume ls`, `docker network ls` and `kind get clusters`. A leftover empty build lock directory is named in the error message.

## Continuous checks

`bash check.sh` runs everything except kind: unit and race tests, two fuzzers, mutations, the Docker lab with Chrome and the generator tests against real Apache. It needs Go 1.27.5, a C compiler, Node.js 22+, Chrome, Docker, curl and Git. GitHub Actions also runs `bash demo.sh kind`. GitLab expects a disposable Linux amd64 runner tagged `isolated-linux-amd64`. Both scan for secrets and known vulnerabilities.
