#!/usr/bin/env bash
# Follows the server log and keeps only the lines that explain what happens to an object:
# key selection, encryption/decryption, request completion. Everything else is startup noise.
#
#   scripts/server-log.sh        follow new lines (start it BEFORE running `lab` commands)
#   scripts/server-log.sh -a     replay the whole file first
cd "$(dirname "$0")/.."
source scripts/env.sh

# tail -F : follow the file by name (survives rotation).  -n 0 : start at the end, i.e. only new lines.
#           With -a we start from line 1 instead.
from=0; [ "${1:-}" = "-a" ] && from=+1

tail -F -n "$from" "$LAB_LOGS/rustfs.log" |
  # jq --unbuffered: print each line as soon as it arrives.
  # fromjson? parses a line as JSON and silently skips lines that are not JSON.
  # select(...): keep only log records whose "target" (the Rust module that logged) and message match,
  # then drop the repetitive "lookup completed" lines.
  # Last line: "HH:MM:SS.mmm  module  message", message cut at 200 characters.
  jq -R -r --unbuffered '
    fromjson?
    | select(.target | test("storage::sse|rio::encrypt_reader|ssec_transport|object_usecase|object::get"))
    | select(.message | test("SSE|sse|encrypt|decrypt|PutObject request completed|GetObject completed|provided_sse_key"))
    | select(.message | test("lookup completed") | not)
    | "\(.timestamp[11:23])  \(.target | sub("^rustfs(_rio)?::";""))  \(.message[0:200])"'
