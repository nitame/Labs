#!/usr/bin/env bash
# What the bootstrap JSON files cannot express, set through Rauthy's admin API (idempotent):
#   allowed_resources: the audiences a client may ask for when it exchanges a token
#   default_aud:       audiences always added to the tokens a client gets (the "aud" claim)
set -euo pipefail
source "$(dirname "$0")/env.sh"

for _ in $(seq 1 60); do
  curl -sf "$IDP/health" > /dev/null && break
  sleep 1
done
curl -sf "$IDP/health" > /dev/null || { echo "Rauthy is not answering on $IDP: start scripts/start-idp.sh first" >&2; exit 1; }

# GET the client, add a field, PUT it back.
patch_client() {
  local id=$1 patch=$2 code
  curl -sf -H "Authorization: $IDP_ADMIN_KEY" "$IDP/clients/$id" | jq -c ". + $patch" > /tmp/idp-lab-client.json
  code=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H "Authorization: $IDP_ADMIN_KEY" \
    -H 'content-type: application/json' --data @/tmp/idp-lab-client.json "$IDP/clients/$id")
  echo "$id: $patch -> HTTP $code"
  rm -f /tmp/idp-lab-client.json
}

patch_client product-service '{"allowed_resources":["foundation-service"]}'
patch_client cli             '{"default_aud":["product-service"]}'
patch_client user-portal     '{"default_aud":["user-service"]}'
