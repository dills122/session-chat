#!/usr/bin/env bash
# Start the throwaway test servers, wait until they answer, and write their
# addresses to ../target/servers.json. Safe to run again while they run.
set -euo pipefail

SERVERS=$(cd "$(dirname "$0")" && pwd)
TARGET=$SERVERS/../target
OUTPUT=$TARGET/servers.json
PROJECT=session-chat-mailbox-test
TIME_LIMIT=300 # seconds to wait for the servers once the containers start

# These must match compose.yaml and tor.Dockerfile.
SMP_IMAGE=simplexchat/smp-server@sha256:e6b8254fcc5d463d6ee910222a773ab95566c926195c6a50129a3059f74b323a
RELAY_IMAGE=scsibug/nostr-rs-relay@sha256:48d54c2d2781577cf3ed2951112f0953dc2c5e7c9d2ea20c64e8c0fa37d16e4d
ALPINE_IMAGE=alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

compose() {
  docker compose --project-name "$PROJECT" --file "$SERVERS/compose.yaml" "$@"
}

say() {
  printf 'up.sh: %s\n' "$*" >&2
}

# A failed first start leaves nothing behind. A failed second run leaves the
# running servers alone, so their mailboxes are not erased.
already_running=$(compose ps --quiet --status running)
remove_on_failure=true
[ -z "$already_running" ] || remove_on_failure=false
tmp=

finish() {
  status=$?
  [ -z "$tmp" ] || rm -f "$tmp"
  if [ "$status" -ne 0 ]; then
    if [ "$remove_on_failure" = true ]; then
      say "failed; removing the test servers"
      "$SERVERS/down.sh" || say "clean up failed; run down.sh by hand"
    else
      say "failed; the servers are still there, run down.sh to remove them"
    fi
  fi
}
trap finish EXIT
trap 'exit 130' INT TERM

fail() {
  say "$*"
  exit 1
}

wrong_image() {
  remove_on_failure=true
  fail "the $1 container does not use the pinned image $2"
}

container_image() {
  id=$(compose ps --all --quiet "$1")
  [ -n "$id" ] || fail "there is no $1 container"
  docker inspect --format '{{.Image}}' "$id"
}

check_digest() {
  image=$(container_image "$1")
  docker image inspect --format '{{join .RepoDigests "\n"}}' "$image" |
    grep -Fxq "$2" || wrong_image "$1" "$2"
}

# The tor image is built here, so check that it starts from the pinned Alpine.
check_base() {
  image=$(container_image tor)
  docker image inspect "$ALPINE_IMAGE" >/dev/null 2>&1 ||
    docker pull --quiet "$ALPINE_IMAGE" >/dev/null
  base=$(docker image inspect --format '{{index .RootFS.Layers 0}}' "$ALPINE_IMAGE")
  used=$(docker image inspect --format '{{index .RootFS.Layers 0}}' "$image")
  [ "$base" = "$used" ] || wrong_image tor "$ALPINE_IMAGE"
}

# Stop waiting when time is up or a container has exited.
keep_waiting() {
  running=$(compose ps --services --status running)
  for service in smp-server relay tor; do
    if ! printf '%s\n' "$running" | grep -Fxq "$service"; then
      compose logs --tail 20 "$service" >&2
      fail "the $service container stopped"
    fi
  done
  if [ "$SECONDS" -ge "$deadline" ]; then
    compose logs --tail 20 >&2
    fail "gave up after $TIME_LIMIT seconds waiting for $1"
  fi
  sleep 2
}

umask 077
mkdir -p "$TARGET"
# A second run keeps the old file until the new one replaces it.
[ "$remove_on_failure" = false ] || rm -f "$OUTPUT"

compose up --detach --build

check_digest smp-server "$SMP_IMAGE"
check_digest relay "$RELAY_IMAGE"
check_base

deadline=$((SECONDS + TIME_LIMIT))

# Docker can accept a connection before the server behind it is listening, so
# each check needs an answer from the server itself. The SimpleX server uses
# Ed25519 certificates, which some curl builds refuse: a TLS refusal still
# comes from the server.
say "waiting for the loopback ports"
until answer=$(curl --verbose --insecure --noproxy '*' --max-time 5 https://127.0.0.1:15223/ 2>&1 || true)
  printf '%s\n' "$answer" | grep -Eq 'alert handshake failure|SSL connection using'; do
  keep_waiting "the SimpleX server on 127.0.0.1:15223"
done
until curl --silent --fail --noproxy '*' --max-time 5 \
  --header 'Accept: application/nostr+json' http://127.0.0.1:18080/ |
  grep -q supported_nips; do
  keep_waiting "the relay on 127.0.0.1:18080"
done

until identity=$(compose exec -T smp-server cat /etc/opt/simplex/fingerprint 2>/dev/null) &&
  printf '%s\n' "$identity" | grep -Eq '^[A-Za-z0-9_-]{43}=?$'; do
  keep_waiting "the SimpleX server identity"
done

onion_name() {
  compose exec -T tor cat "/var/lib/tor/$1/hostname" 2>/dev/null
}

until smp_onion=$(onion_name smp) && relay_onion=$(onion_name relay); do
  keep_waiting "the onion addresses"
done

# Ask Tor to fetch both descriptors from the network. An address counts as
# published only when its descriptor comes back.
fetch_descriptors() {
  compose exec -T tor sh -c '
    cookie=$(od -An -v -tx1 /var/lib/tor/control_auth_cookie | tr -d " \n")
    {
      printf "AUTHENTICATE %s\r\nSETEVENTS HS_DESC\r\n" "$cookie"
      printf "HSFETCH %s\r\n" "$@"
      sleep 10
      printf "QUIT\r\n"
    } | nc 127.0.0.1 9051
  ' sh "${smp_onion%.onion}" "${relay_onion%.onion}"
}

published() {
  printf '%s\n' "$events" | grep -q "^650 HS_DESC RECEIVED ${1%.onion} "
}

say "waiting for both onion addresses to be published (this can take minutes)"
until events=$(fetch_descriptors) && published "$smp_onion" && published "$relay_onion"; do
  keep_waiting "the onion addresses to be published"
done

tmp=$(mktemp "$TARGET/.servers.json.XXXXXX")
jq -n \
  --arg smp_onion "$smp_onion" \
  --arg smp_identity "$identity" \
  --arg relay_onion "$relay_onion" \
  '{
    smp_onion: $smp_onion,
    smp_identity: $smp_identity,
    relay_onion: $relay_onion,
    smp_loopback: "127.0.0.1:15223",
    relay_loopback: "127.0.0.1:18080"
  }' >"$tmp"
mv "$tmp" "$OUTPUT"
tmp=

say "ready"
cat "$OUTPUT"
