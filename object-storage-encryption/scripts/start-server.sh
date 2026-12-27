#!/usr/bin/env bash
# Starts the RustFS S3 server on 127.0.0.1:9000 and keeps it in the foreground (Ctrl+C stops it).
#
# The server prints NOTHING on this terminal by design: it writes its log to $LAB_LOGS/rustfs.log
# (one JSON object per line). Read it filtered with scripts/server-log.sh, in another terminal.

# -e: stop on the first failing command, -u: error on unset variables, -o pipefail: a failure inside a pipe counts.
set -euo pipefail
# Run from the lab root whatever the directory we were called from ("$0" = path of this script).
cd "$(dirname "$0")/.."
source scripts/env.sh

mkdir -p "$LAB_KEYS" "$LAB_DATA" "$LAB_LOGS"

# SSE-S3 master key of the *server*: 32 random bytes (= 256 bits), base64 encoded, created once.
# RustFS uses it to wrap (encrypt) the per-object data keys. It is the server's secret, not ours.
[ -f "$LAB_KEYS/server-master.b64" ] || openssl rand -base64 32 > "$LAB_KEYS/server-master.b64"
export RUSTFS_SSE_S3_MASTER_KEY="$(cat "$LAB_KEYS/server-master.b64")"

# Admin credentials of the server (same as the client's, to keep the lab short).
export RUSTFS_ACCESS_KEY="$AWS_ACCESS_KEY_ID"
export RUSTFS_SECRET_KEY="$AWS_SECRET_ACCESS_KEY"

# Logging: `debug` level shows how the server picks the key and encrypts/decrypts each object.
export RUSTFS_OBS_LOGGER_LEVEL=debug
export RUSTFS_OBS_LOG_DIRECTORY="$LAB_LOGS"
export RUSTFS_OBS_LOG_STDOUT_ENABLED=false

cat <<BANNER
RustFS S3 endpoint : $AWS_ENDPOINT_URL
object bytes (disk): $LAB_DATA
server log         : $LAB_LOGS/rustfs.log   (run scripts/server-log.sh in another terminal)
Ctrl+C to stop. Nothing more is printed here: that is normal.
BANNER

# `exec` replaces this script by the server process, so Ctrl+C reaches the server directly.
exec rustfs server --address 127.0.0.1:9000 "$LAB_DATA"
