#!/bin/sh
# Run each execsnoop for a few seconds while two programs start, one pinned
# to CPU 0 and one to CPU 1, and show what each tool printed (chapter 7: check
# that a hook sees events on every CPU).
cd "$(dirname "$0")"
. ./tools.sh
echo "$TOOLS" | while IFS=: read -r name cmd; do
  out=$(mktemp)
  sudo $cmd 4 >"$out" 2>&1 &
  # Wait for the header (at most 30 s: BCC compiles first).
  i=0; until grep -q FILENAME "$out" || [ $i -ge 300 ]; do
    sleep 0.1; i=$((i + 1)); done
  taskset -c 0 /bin/true
  taskset -c 1 /bin/echo >/dev/null
  wait
  echo "--- $name"
  grep -E "PID|/bin/(true|echo)$" "$out"
  rm -f "$out"
done
