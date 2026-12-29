#!/bin/sh
# Runs every public card model with ProVerif and compares each result with
# expected.txt. Proposed, not in force. See README.md.
#
#   sh docs/models/public-card/run.sh
#
# It fails if any result differs, if a run gives more or fewer results than
# expected (none at all included), or if a run stops early or runs out of
# time. Settings: PROVERIF_IMAGE (default session-chat-proverif:2.05),
# PROVERIF_TIME_LIMIT in seconds for each run (default 1800) and
# PROVERIF_JOBS, runs at the same time (default 4).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
image=${PROVERIF_IMAGE:-session-chat-proverif:2.05}
limit=${PROVERIF_TIME_LIMIT:-1800}
jobs=${PROVERIF_JOBS:-4}

if [ "${1:-}" = "--one" ]; then
  # One run. The arguments come from expected.txt: scenario, binding file.
  scenario=$2
  bindings=$3
  out=$PUBLIC_CARD_MODEL_OUT
  name="$scenario.$bindings"
  start=$(date +%s)
  status=0
  docker run --rm --init --network none -v "$here:/model:ro" \
    --entrypoint timeout "$image" "$limit" \
    proverif -lib primitives -lib "$bindings" -lib protocol "$scenario.pv" \
    > "$out/$name.log" 2>&1 || status=$?
  echo "$status $(( $(date +%s) - start ))" > "$out/$name.status"
  exit 0
fi

command -v docker > /dev/null || { echo "docker is not available" >&2; exit 1; }

out=$(mktemp -d "${TMPDIR:-/tmp}/public-card-model.XXXXXX")
PUBLIC_CARD_MODEL_OUT=$out
export PUBLIC_CARD_MODEL_OUT

grep -v '^#' "$here/expected.txt" | awk 'NF' > "$out/expected.list"
awk '{ print $1, $2 }' "$out/expected.list" \
  | xargs -n 2 -P "$jobs" sh "$here/run.sh" --one

failed=0
printf '%-22s %-27s %5s  %s\n' scenario bindings secs result
while read -r scenario bindings expected; do
  name="$scenario.$bindings"
  log="$out/$name.log"
  if [ ! -f "$out/$name.status" ]; then
    printf '%-22s %-27s %5s  %s\n' "$scenario" "$bindings" "-" "FAIL: did not run"
    failed=1
    continue
  fi
  read -r status secs < "$out/$name.status"
  got=$(grep '^RESULT ' "$log" | grep -v '^RESULT (' \
    | sed -e 's/.* is true\.$/true/' -e 's/.* is false\.$/false/' \
          -e 's/.* cannot be proved\.$/cannot/' | tr '\n' ' ' | sed 's/ *$//')
  want=$(echo "$expected" | tr -s ' \t' ' ' | sed 's/ *$//')
  if [ "$status" -ne 0 ]; then
    verdict="FAIL: exit $status (143 means the time limit)"
    failed=1
  elif [ -z "$got" ]; then
    verdict="FAIL: no result"
    failed=1
  elif [ "$got" != "$want" ]; then
    verdict="FAIL: got $got"
    failed=1
  else
    verdict="ok"
  fi
  printf '%-22s %-27s %5s  %s\n' "$scenario" "$bindings" "$secs" "$verdict"
done < "$out/expected.list"

echo "Logs: $out"
if [ "$failed" -ne 0 ]; then
  echo "Some results differ from expected.txt." >&2
  exit 1
fi
echo "All results match expected.txt."
