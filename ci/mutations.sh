#!/usr/bin/env bash
# Usage: bash ci/mutations.sh. Work on disposable source copies only.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp go.mod go.sum ./*.go "$tmp/"
break_rule() {
  local file=$1 rule=$2 test=$3 name=$4
  sed "$rule" "$file" > "$tmp/$file"
  if (cd "$tmp" && go test -count=1 -run "^$test$") >"$tmp/result" 2>&1; then
    echo "$name escaped"; exit 1
  fi
  grep -q "^--- FAIL: $test" "$tmp/result"
  echo "Caught $name in $test"
  cp "$file" "$tmp/"
}
break_rule main.go 's/row != "orders,entra"/false/' TestCatalog 'unrestricted catalog'
break_rule main.go 's/hd:studio.example/hd:other.example/' TestCatalog 'changed Workspace requirement'
break_rule main.go 's/tid:tenant-a/tid:tenant-b/' TestCatalog 'changed Entra tenant'
break_rule issuer.go '/delete(i.codes, code)/d' TestOneTimeGrant 'authorization code reuse'
break_rule iap.go 's/jwt.WithAudience(aud), //' TestIAP 'missing audience validation'
break_rule iap.go 's/11\*time.Minute/12*time.Minute/' TestIAP 'excess assertion lifetime'
break_rule apps.go 's/req.Header.Set("X-User", account)/req.Header = r.Header.Clone()/' TestIAP 'header pass-through'
go test -count=1 ./...
