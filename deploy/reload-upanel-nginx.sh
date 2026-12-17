#!/usr/bin/env bash
set -euo pipefail

CONTAINER="${UPANEL_NGINX_CONTAINER:-upanel-nginx}"
if docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null | grep -qx 'true'; then
    docker exec "$CONTAINER" nginx -t
    docker exec "$CONTAINER" nginx -s reload
fi
