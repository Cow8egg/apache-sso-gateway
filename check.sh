#!/usr/bin/env bash
# Usage: bash check.sh from the repository root.
set -euo pipefail
test -z "$(gofmt -l ./*.go)"
go mod verify
go vet ./...
go test -race -count=1 -timeout 90s -v ./...
go doc -cmd . >/dev/null
node --check browser.mjs
node provider-check.mjs --offline
bash -n demo.sh
bash demo.sh docker
