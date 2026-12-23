#!/usr/bin/env bash
# Usage: bash demo.sh [docker|kind|serve]. Both drills clean up on exit.
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:-docker}
case "$mode" in
  docker|kind|serve) ;;
  *) echo 'Usage: bash demo.sh [docker|kind|serve]' >&2; exit 2 ;;
esac
if [[ "$mode" == serve ]]; then LAB_PORT=${LAB_PORT:-18080}; fi
export LAB_PORT=${LAB_PORT:-$((16000 + RANDOM))}
[[ "$LAB_PORT" =~ ^[1-9][0-9]{3,4}$ && "$LAB_PORT" -gt 1023 && "$LAB_PORT" -lt 65535 ]] || exit 2
first=$LAB_PORT
second=$((first+1))
echo "Lab on 127.0.0.1 ports $first and $second"
image=apache-sso-gateway:local
name="sso-$$-$RANDOM"
tmp=$(mktemp -d)
container= cluster= forward= building=
lock="${TMPDIR:-/tmp}/apache-sso-build-$UID"
cleanup() {
  result=$?
  trap - EXIT INT TERM
  if [[ -n "$building" ]]; then rmdir "$lock" || result=1; fi
  if [[ -n "$forward" ]]; then kill "$forward" 2>/dev/null || true; wait "$forward" 2>/dev/null || true; fi
  if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null || result=1; fi
  if [[ -n "$cluster" ]]; then kind delete cluster --name "$cluster" || result=1; fi
  rm -rf -- "$tmp"
  echo "Cleanup complete, exit $result after ${SECONDS}s"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
for port in "$first" "$second"; do
  if (echo >/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then echo "Loopback port $port busy" >&2; exit 1; fi
done
# Serialize image publication. Concurrent BuildKit exports can race on a tag.
for ((attempt=0;attempt<180;attempt++)); do
  if mkdir "$lock" 2>/dev/null; then building=1; break; fi
  sleep 1
done
if [[ -z "$building" ]]; then echo "Build lock busy at $lock" >&2; exit 1; fi
docker build -t "$image" .
imageID=$(docker image inspect --format '{{.Id}}' "$image")
if [[ "$mode" != kind ]]; then
  image=$imageID
  rmdir "$lock"
  building=
fi
docker run --rm --network none --read-only --tmpfs /tmp:mode=1777,size=16m --cap-drop=ALL "$image" check-providers
if [[ "$mode" == kind ]]; then
  export KUBECONFIG="$tmp/config"
  cluster=$name
  kind create cluster --name "$cluster" --wait 120s --image kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
  kind load docker-image "$image" --name "$cluster"
  rmdir "$lock"
  building=
  sed "s/18080/$first/g" pod.yml | kubectl apply -f -
  kubectl wait --for=condition=Ready pod/gateway --timeout=90s
  kubectl port-forward --address 127.0.0.1 pod/gateway "$first" "$second" >"$tmp/forward" 2>&1 &
  forward=$!
  cli=(kubectl exec -i gateway --)
else
  container=$(docker run --name "$name" -d --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --pids-limit 192 --memory 256m --tmpfs /tmp:mode=1777,size=16m \
    -e LAB_PORT -p "127.0.0.1:$first:$first" -p "127.0.0.1:$second:$second" "$image")
  cli=(docker exec -i "$container")
fi
status() {
  curl --noproxy '*' --max-time 2 -s -o /dev/null -w '%{http_code}' -H 'Accept: text/html' "http://127.0.0.1:$1/$2/"
}
wait_login() {
  for ((i=0;i<60;i++)); do
    if [[ $(status "$@") == 302 ]]; then return; fi
    sleep .25
  done
  echo "No login challenge for $2" >&2
  exit 1
}
wait_login "$first" reports
[[ $(status "$second" orders) == 403 ]]
if [[ "$mode" == serve ]]; then
  echo "Open http://127.0.0.1:$first/reports/ or run docker exec -i $name gateway preview < examples/team.csv"
  echo 'Press Ctrl+C to stop.'
  docker wait "$container"
  exit 1
fi
echo 'Baseline: orders denied before onboarding'
start=$(node -p "Date.now()")
"${cli[@]}" gateway preview < examples/team.csv
[[ $(status "$second" orders) == 403 ]]
"${cli[@]}" gateway apply < examples/team.csv >/dev/null
wait_login "$second" orders
echo "Onboarding to login challenge in $(($(node -p "Date.now()")-start))ms"
before=$("${cli[@]}" sha256sum /tmp/sso/live.conf)
if "${cli[@]}" gateway apply < examples/rejected.csv; then exit 1; fi
# Simulate a missing operator include during configtest, then restore it.
"${cli[@]}" mv /tmp/sso/entra.secret /tmp/sso/held
if "${cli[@]}" gateway apply < examples/start.csv; then exit 1; fi
"${cli[@]}" mv /tmp/sso/held /tmp/sso/entra.secret
[[ "$before" == "$("${cli[@]}" sha256sum /tmp/sso/live.conf)" ]]
"${cli[@]}" test -S /tmp/sso/reports.origin
"${cli[@]}" test -S /tmp/sso/orders.origin
for app in reports orders; do
  for port in "$first" "$second"; do
    [[ $(status "$port" "$app.origin") == 403 ]]
  done
done
echo 'Rejected catalog left live file unchanged, origins use private sockets'
TMPDIR="$tmp" node browser.mjs "${cli[@]}"
