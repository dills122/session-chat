#!/usr/bin/env bash
# Stop the throwaway test servers and erase their containers, network and
# volumes. Only this Compose project is touched.
set -euo pipefail

SERVERS=$(cd "$(dirname "$0")" && pwd)

docker compose --project-name session-chat-mailbox-test \
  --file "$SERVERS/compose.yaml" down --volumes --remove-orphans
rm -f "$SERVERS/../target/servers.json" "$SERVERS"/../target/.servers.json.*
