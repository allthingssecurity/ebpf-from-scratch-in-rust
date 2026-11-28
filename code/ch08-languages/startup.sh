#!/bin/sh
# Time from starting each tool to its first event, three runs each, and its
# peak memory. Run as root: sudo ./startup.sh
cd "$(dirname "$0")"
. ./tools.sh
first_event() {
  out=$(mktemp)
  t0=$(date +%s%N)
  $1 30 >"$out" 2>/dev/null &
  # Line 1 is the header; line 2 is the first exec the tool saw. The loop's
  # own sleep and wc processes are the execs it sees.
  until [ "$(wc -l <"$out")" -ge 2 ] || ! kill -0 $! 2>/dev/null; do
    sleep 0.005; done
  t1=$(date +%s%N)
  kill $! 2>/dev/null; wait 2>/dev/null
  rm -f "$out"
  echo $(( (t1 - t0) / 1000000 ))
}
echo "$TOOLS" | while IFS=: read -r name cmd; do
  runs=""
  for r in 1 2 3; do runs="$runs $(first_event "$cmd") ms"; done
  echo "$name: first event after$runs"
done
# Peak RSS over 5 s with an exec every 10 ms; also what bpftool says about
# the loaded program while it runs.
( while :; do /bin/true; sleep 0.01; done ) & loop=$!
echo "$TOOLS" | while IFS=: read -r name cmd; do
  /usr/bin/time -f "$name: peak RSS %M KB, %e s wall, %U s user, %S s sys" \
    $cmd 5 >/dev/null 2>/tmp/time.$$ &
  sleep 3
  /usr/local/sbin/bpftool prog show -j | python3 -c '
import json, sys
for p in json.load(sys.stdin):
    if p.get("type") == "tracepoint" and p.get("pids"):
        print("   prog %s: xlated %d B, jited %d B, verified_insns %s,"
              " memlock %d B" % (p["name"], p["bytes_xlated"],
              p["bytes_jited"], p.get("verified_insns"), p["bytes_memlock"]))'
  wait $!
  grep peak /tmp/time.$$
done
kill $loop; rm -f /tmp/time.$$
