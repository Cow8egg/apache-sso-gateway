#!/usr/bin/env bash
# Usage: bash check.sh from the repository root.
set -euo pipefail
test -z "$(gofmt -l ./*.go)"
go mod verify
go vet ./...
go test -race -count=1 -timeout 90s -v ./...
go test -run '^$' -fuzz '^FuzzCatalog$' -fuzztime "${FUZZTIME:-20s}" .
go test -run '^$' -fuzz '^FuzzHeaders$' -fuzztime "${FUZZTIME:-20s}" .
go doc -cmd . >/dev/null
node --check browser.mjs
node --check wire.mjs
node provider-check.mjs --offline
bash -n demo.sh
bash ci/mutations.sh
bash demo.sh docker
# Repeat the generator tests inside the image, where real Apache judges the output.
suite=$(mktemp -d)
trap 'rm -rf -- "$suite"' EXIT
CGO_ENABLED=0 GOOS=linux GOARCH=$(docker image inspect --format '{{.Architecture}}' apache-sso-gateway:local) go test -c -o "$suite/gateway.test" .
chmod 755 "$suite"
docker run --rm --network none --read-only --cap-drop=ALL --tmpfs /tmp:mode=1777,size=64m \
  -v "$suite:/suite:ro" -v "$PWD/examples:/work/examples:ro" -w /work -e REAL_APACHE=apache2 --entrypoint /suite/gateway.test \
  apache-sso-gateway:local -test.v -test.run '^(TestValidCatalogs|TestCatalog|TestInjection|TestProfiles)$'
