#!/usr/bin/env bash
# "Steal the disk" test: can we read the marker of each object straight from the server's files?
# Nothing here talks to the server: we only look at the directory where it stores its bytes.
cd "$(dirname "$0")/.."

for m in PLAIN SSES3 SSEC CSE; do
  # grep options:
  #   -r  recursive: search every file under data/
  #   -l  list only the NAMES of matching files (instead of the matching lines)
  #   -a  treat binary files as text. Server files are binary, without -a grep only says "Binary file matches"
  # 2>/dev/null hides errors (data/ may not exist yet).
  # wc -l counts lines, so here: the number of files that contain the marker.
  n=$(grep -rla "MARKER-$m" data 2>/dev/null | wc -l)
  if [ "$n" -gt 0 ]; then
    printf '%-6s readable on disk  <-- plaintext\n' "$m"
  else
    printf '%-6s not found on disk\n' "$m"
  fi
done
