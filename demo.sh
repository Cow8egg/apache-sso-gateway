#!/usr/bin/env bash
# Usage: bash demo.sh [docker|kind|serve]
#        bash demo.sh try URL HEADER     put your own app behind the lab sign-in
# Every mode removes what it created on exit.
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:-docker}
case "$mode" in
  docker|kind|serve) ;;
  # Inside a container, localhost is the container itself.
  try) [[ $# == 3 ]] && set -- "$1" "$(sed -E 's#^(https?://)(localhost|127[.]0[.]0[.]1)([:/]|$)#\1host.docker.internal\3#' <<<"$2")" "$3" || { echo 'Usage: bash demo.sh try http://container-or-host:port X-Remote-User' >&2; exit 2; } ;;
  *) echo 'Usage: bash demo.sh [docker|kind|serve|try URL HEADER]' >&2; exit 2 ;;
esac
if [[ "$mode" == serve || "$mode" == try ]]; then LAB_PORT=${LAB_PORT:-18080}; fi
export LAB_PORT=${LAB_PORT:-$((16000 + RANDOM))}
[[ "$LAB_PORT" =~ ^[1-9][0-9]{3,4}$ && "$LAB_PORT" -gt 1023 && "$LAB_PORT" -lt 65535 ]] || exit 2
first=$LAB_PORT
second=$((first+1))
echo "Lab on 127.0.0.1 ports $first and $second"
image=apache-sso-gateway:local
gitea=gitea/gitea:28.5.0-rootless@sha256:90653821ae0010ec43d8cc186521dc4a967f24c48b28cece3200468e5409da06
name="sso-$$-$RANDOM"
tmp=$(mktemp -d)
container= cluster= forward= building= app= network= volume=
lock="${TMPDIR:-/tmp}/apache-sso-build-$UID"
cleanup() {
  result=$?
  trap - EXIT INT TERM
  if [[ -n "$building" ]]; then rmdir "$lock" || result=1; fi
  if [[ -n "$forward" ]]; then kill "$forward" 2>/dev/null || true; wait "$forward" 2>/dev/null || true; fi
  if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null || result=1; fi
  if [[ -n "$app" ]]; then docker rm -f "$app" >/dev/null || result=1; fi
  if [[ -n "$network" ]]; then docker network rm "$network" >/dev/null || result=1; fi
  if [[ -n "$volume" ]]; then docker volume rm "$volume" >/dev/null || result=1; fi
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
# The live Google and Entra example must pass apache2 -t without any network.
docker run --rm --network none --read-only --tmpfs /tmp:mode=1777,size=16m --cap-drop=ALL -v "$PWD/examples/site:/etc/gateway:ro" "$image" check
if [[ "$mode" == kind ]]; then
  export KUBECONFIG="$tmp/config"
  cluster=$name
  kind create cluster --name "$cluster" --wait 120s --image kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
  kind load docker-image "$image" --name "$cluster"
  rmdir "$lock"
  building=
  sed -e "s/18080/$first/g" -e "s/18081/$second/g" pod.yml | kubectl apply -f -
  kubectl wait --for=condition=Ready pod/gateway pod/gitea --timeout=240s
  if kubectl exec outsider -- wget -q -T 3 -O /dev/null http://gitea:3000/; then echo 'Gitea is reachable around the gateway' >&2; exit 1; fi
  echo 'Gitea refuses pods other than the gateway'
  kubectl port-forward --address 127.0.0.1 pod/gateway "$first" "$second" >"$tmp/forward" 2>&1 &
  forward=$!
  cli=(kubectl exec -i gateway --)
else
  volume=$(docker volume create "$name")
  options=(-e LAB_PORT)
  if [[ "$mode" == try ]]; then
    options+=(-e "TRY_URL=$2" -e "TRY_HEADER=$3")
    # Docker Desktop and Colima resolve this name themselves.
    if [[ $(uname) == Linux ]]; then options+=(--add-host host.docker.internal:host-gateway); fi
  else
    # Gitea sits on an internal network, so only the gateway can reach it.
    network=$name
    docker network create --internal "$network" >/dev/null
    app=$(docker run --name "$name-gitea" -d --network "$network" --network-alias gitea --read-only --cap-drop=ALL --security-opt=no-new-privileges \
      --memory 512m --tmpfs /tmp:mode=1777 --tmpfs /var/lib/gitea:uid=1000,gid=1000,mode=0750 --tmpfs /etc/gitea:uid=1000,gid=1000,mode=0750 \
      -e GITEA__security__INSTALL_LOCK=true -e 'GITEA__security__REVERSE_PROXY_TRUSTED_PROXIES=*' -e GITEA__database__DB_TYPE=sqlite3 \
      -e GITEA__service__ENABLE_REVERSE_PROXY_AUTHENTICATION=true -e GITEA__service__ENABLE_REVERSE_PROXY_AUTO_REGISTRATION=true \
      -e "GITEA__server__ROOT_URL=http://gitea.entra.localhost:$second/" "$gitea")
  fi
  launch() {
    container=$(docker run --name "$name" -d --read-only --cap-drop=ALL --security-opt=no-new-privileges \
      --pids-limit 512 --memory 512m --tmpfs /tmp:mode=1777,size=64m -v "$volume:/var/lib/gateway" \
      -p "127.0.0.1:$first:$first" -p "127.0.0.1:$second:$second" "${options[@]}" "$image")
    if [[ -n "$network" ]]; then docker network connect "$network" "$container"; fi
  }
  launch
  if [[ "$mode" == try ]]; then
    target=${2#*://}; target=${target%%[:/]*}
    # Join the network of a local container with that name.
    for n in $(docker inspect --type container --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$target" 2>/dev/null); do
      if [[ "$n" != bridge ]]; then docker network connect "$n" "$container"; fi
    done
  fi
  cli=(docker exec -i "$container")
fi
status() {
  curl --noproxy '*' --max-time 2 -s -o /dev/null -w '%{http_code}' -H 'Accept: text/html' -H "Host: ${3:-127.0.0.1}:$1" "http://127.0.0.1:$1/$2"
}
wait_login() {
  for ((i=0;i<60;i++)); do
    if [[ $(status "$@") == 302 ]]; then return; fi
    if [[ -n "$container" && $(docker inspect --format '{{.State.Running}}' "$container") != true ]]; then break; fi
    sleep .25
  done
  echo "No login challenge for $2" >&2
  if [[ -n "$container" ]]; then docker logs --tail 5 "$container" >&2; fi
  exit 1
}
now() { node -p "Date.now()"; }
wait_login "$first" reports/
if [[ "$mode" == try ]]; then
  echo "Open http://mine.entra.localhost:$second/ and choose Member."
  echo "The first visit is refused with a reference. Link it to an account your app knows, then reload:"
  echo "  docker exec $name gateway accounts link --app mine --ref REFERENCE --account YOUR_USER --by you --reason 'first try'"
  echo 'Press Ctrl+C to stop.'
  docker wait "$container"
  exit 1
fi
[[ $(status "$second" orders/) == 403 ]]
if [[ "$mode" == serve ]]; then
  echo "Open http://127.0.0.1:$first/reports/ or run docker exec -i $name gateway preview < examples/team.json"
  echo 'Press Ctrl+C to stop.'
  docker wait "$container"
  exit 1
fi
echo 'Baseline: orders and Gitea denied before onboarding'
gitea_host=gitea.entra.localhost
[[ $(status "$second" '' "$gitea_host") == 403 ]]
"${cli[@]}" gateway apply < examples/team.json >/dev/null
wait_login "$second" orders/
"${cli[@]}" gateway preview < examples/third-app.json
[[ $(status "$second" '' "$gitea_host") == 403 ]]
times=()
for round in 1 2 3 4 5; do
  if ((round>1)); then "${cli[@]}" gateway rollback >/dev/null; [[ $(status "$second" '' "$gitea_host") == 403 ]]; fi
  start=$(now)
  "${cli[@]}" gateway preview < examples/third-app.json >/dev/null
  "${cli[@]}" gateway apply < examples/third-app.json >/dev/null
  wait_login "$second" '' "$gitea_host"
  times+=("$(($(now)-start))")
done
sorted=($(printf '%s\n' "${times[@]}" | sort -n))
echo "Gitea onboarded 5 times, preview to login challenge: median ${sorted[2]}ms, range ${sorted[0]}-${sorted[4]}ms"

before=$("${cli[@]}" sha256sum /tmp/sso/live/apache.conf)
unchanged() { [[ "$before" == "$("${cli[@]}" sha256sum /tmp/sso/live/apache.conf)" ]]; }
if "${cli[@]}" gateway apply < examples/rejected.json; then exit 1; fi
# Simulate a missing operator include during configtest, then restore it.
"${cli[@]}" mv /tmp/sso/entra.secret /tmp/sso/held
if "${cli[@]}" gateway apply < examples/start.json; then exit 1; fi
"${cli[@]}" mv /tmp/sso/held /tmp/sso/entra.secret
unchanged
# The syntax check passes but Apache ignores the reload.
"${cli[@]}" sh -c 'kill -STOP "$(cat /tmp/sso/httpd.pid)"'
if "${cli[@]}" gateway apply < examples/start.json >/dev/null; then exit 1; fi
"${cli[@]}" sh -c 'kill -CONT "$(cat /tmp/sso/httpd.pid)"'
unchanged
wait_login "$second" '' "$gitea_host"
# Apache dies. The supervisor restarts the live configuration.
"${cli[@]}" sh -c 'kill -KILL "$(cat /tmp/sso/httpd.pid)"'
sleep .3
wait_login "$second" '' "$gitea_host"
unchanged
"${cli[@]}" gateway rollback >/dev/null
[[ $(status "$second" '' "$gitea_host") == 403 ]]
"${cli[@]}" gateway rollback >/dev/null
wait_login "$second" '' "$gitea_host"
echo 'Rejected catalog, failed check, ignored reload and killed Apache all kept the same live file. Rollback works both ways'
"${cli[@]}" test -S /tmp/sso/boundary.sock
for app_name in reports orders; do
  for port in "$first" "$second"; do
    [[ $(status "$port" "$app_name.origin/") == 403 ]]
  done
done
node wire.mjs "${cli[@]}"
TMPDIR="$tmp" node browser.mjs "${cli[@]}"

# Accounts and the accepted catalog live on the volume, not in the process.
saved=$("${cli[@]}" gateway accounts verify)
echo "$saved"
if [[ "$mode" == kind ]]; then
  kill "$forward"; wait "$forward" 2>/dev/null || true
  kubectl delete pod gateway --wait=true >/dev/null
  sed -e "s/18080/$first/g" -e "s/18081/$second/g" pod.yml | kubectl apply -f - >/dev/null
  kubectl wait --for=condition=Ready pod/gateway --timeout=90s >/dev/null
  kubectl port-forward --address 127.0.0.1 pod/gateway "$first" "$second" >"$tmp/forward" 2>&1 &
  forward=$!
else
  docker rm -f "$container" >/dev/null
  container=
  launch
  cli=(docker exec -i "$container")
fi
wait_login "$second" '' "$gitea_host"
[[ "$saved" == "$("${cli[@]}" gateway accounts verify)" ]]
"${cli[@]}" gateway accounts list | grep -q "$(printf 'gitea\talex\t')"
echo 'New gateway instance kept the Gitea route and every account link'
