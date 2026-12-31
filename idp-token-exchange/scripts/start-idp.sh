#!/usr/bin/env bash
# Terminal A: the identity provider (Rauthy). Prints a banner, then nothing: its log is in idp/rauthy.log.
#   scripts/start-idp.sh            start (first start loads idp/bootstrap/*.json)
#   scripts/start-idp.sh --reset    wipe idp/data first: back to the initial users and clients
set -euo pipefail
cd "$(dirname "$0")/../idp"

if [ "${1:-}" = "--reset" ]; then
  rm -rf data
fi

cat <<BANNER
Rauthy (identity provider)  http://localhost:8080/auth/v1/
  discovery   http://localhost:8080/auth/v1/.well-known/openid-configuration
  log         idp/rauthy.log   (tail -f it; it is very verbose)
  next        scripts/provision.sh in another terminal (it waits until the IdP answers)
Ctrl+C to stop.
BANNER

# Rauthy prints its log to stdout: keep the terminal quiet and the log in a file.
exec rauthy serve -c config.toml > rauthy.log 2>&1
