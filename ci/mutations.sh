#!/usr/bin/env bash
# Usage: bash ci/mutations.sh. Break one guarantee per disposable copy and
# require the named test to fail. Runs four copies at a time.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
count=0
break_rule() {
  local file=$1 rule=$2 test=$3 name=$4 copy
  count=$((count+1))
  copy="$tmp/$count"
  mkdir "$copy"
  cp -R go.mod go.sum ./*.go examples "$copy/"
  sed "$rule" "$file" > "$copy/$file"
  if cmp -s "$file" "$copy/$file"; then echo "$name: rule no longer matches $file"; exit 1; fi
  while (($(jobs -rp | wc -l) >= 4)); do sleep .1; done
  (
    if (cd "$copy" && go test -count=1 -timeout 90s -run "^$test$") >"$copy/result" 2>&1; then
      echo "ESCAPED $name"
    elif grep -q "^--- FAIL: $test" "$copy/result"; then
      echo "Caught $name in $test"
    else
      echo "BROKEN $name"; tail -5 "$copy/result"
    fi
  ) >"$tmp/$count.out" &
}
# What a team may ask for
break_rule catalog.go 's/, json.RejectUnknownMembers(true)//' TestCatalog 'open catalog schema'
break_rule catalog.go 's/!slices.Contains(pr.Domains, a.Require.Domain)/false/' TestCatalog 'changed Workspace requirement'
break_rule catalog.go 's/ || a.Require.Tenant != pr.Tenant//' TestCatalog 'changed Entra tenant'
break_rule catalog.go 's/up.Provider != a.Provider/false/' TestCatalog 'app moved to another provider'
break_rule catalog.go 's/!slices.Contains(up.Groups, g)/false/' TestCatalog 'group wider than the operator allows'
break_rule catalog.go 's/{1,3}\$`/{1,3}`/' TestInjection 'unanchored path pattern'
break_rule catalog.go 's/ || ip.IsLinkLocalUnicast()//' TestPolicy 'metadata address as upstream'
break_rule proxy.go 's/return checkIP(at.Addr())/checkIP(at.Addr()); return nil/' TestDialGuard 'unchecked resolved address'
# What Apache enforces
break_rule render.go 's/  Require claim hd:%s/  Require claim email:%s/' TestCatalog 'Workspace claim missing from Apache'
break_rule render.go 's/RequestHeader unset %s early/RequestHeader unset %s/' TestCatalog 'late header removal'
break_rule install.go 's/return s.restore(old, err)/return err/' TestInstall 'no rollback after a failed reload'
break_rule install.go 's/err = s.await(id)/err = nil/' TestInstall 'reload success assumed'
# What the boundary repeats
break_rule proxy.go 's/!ok || issuer != pr.issuer()/!ok/' TestBoundaryPolicy 'identity from another issuer'
break_rule proxy.go 's/ || tid != a.Require.Tenant//' TestBoundaryPolicy 'identity from another tenant'
break_rule proxy.go 's/len(a.Require.Groups) > 0/false/' TestBoundaryPolicy 'missing group check'
break_rule proxy.go 's/len(v) != 1 ||/len(v) == 0 ||/' TestBoundaryPolicy 'duplicate claim headers'
break_rule proxy.go 's/!plain || //' TestSpoofedHeaders 'underscore header spoofing'
break_rule proxy.go 's/slices.Contains(identityFamily, lower) || //' TestSpoofedHeaders 'other identity headers forwarded'
break_rule proxy.go 's/!gatewayCookie(name)/name != ""/' TestProxy 'session cookie sent to the app'
break_rule proxy.go 's/!found || gatewayCookie(name)/!found || name == ""/' TestProxy 'session fixation by the app'
break_rule proxy.go 's/ || r.Header.Get("Origin") != origin//' TestWebSocket 'cross-site WebSocket'
break_rule proxy.go 's/err != nil || now != user || !still()/err != nil || now == "never"/' TestWebSocket 'open socket after unlink'
# Accounts
break_rule accounts.go 's/strings.EqualFold(name, c.Account)/false/' TestAccounts 'silent account merge'
break_rule accounts.go 's/held != c.Expect/false/' TestAccounts 'overwritten link'
break_rule accounts.go 's/ || e.Hash != e.digest()//' TestJournalDamage 'edited journal'
break_rule accounts.go 's/syscall.LOCK_EX/syscall.LOCK_SH/' TestConcurrentLinks 'unserialized account changes'
# Issuer and IAP
break_rule issuer.go '/delete(i.codes, code)/d' TestOneTimeGrant 'authorization code reuse'
break_rule iap.go 's/jwt.WithAudience(aud), //' TestIAP 'missing audience validation'
break_rule iap.go 's/11\*time.Minute/12*time.Minute/' TestIAP 'excess assertion lifetime'
break_rule proxy.go '/clean(p.Out.Header, up.IdentityHeader)/d' TestIAP 'assertion header pass-through'
wait
for ((n=1;n<=count;n++)); do cat "$tmp/$n.out"; done
if grep -hE '^(ESCAPED|BROKEN)' "$tmp"/*.out >/dev/null; then exit 1; fi
go test -count=1 -timeout 90s ./...
echo "$count of $count mutations caught, the unchanged suite passes"
