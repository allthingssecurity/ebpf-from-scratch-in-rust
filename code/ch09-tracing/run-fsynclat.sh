#!/bin/sh
# fsync latency histograms: quiet shop, then shop plus backup job.
# Usage: ./run-fsynclat.sh [SECONDS] [MB]
cd "$(dirname "$0")"; . ./lib.sh
s=${1:-20}; mb=${2:-16}
o=$(mktemp)
for job in none backup; do
  echo "######## $job"
  start_tracer "$o" $T/fsynclat "$((s + 1))"
  [ $job = backup ] && ./backup-job.sh "$s" "$mb" &
  shop-load 127.0.0.1:80 "$s" 4 | grep -E "endpoint|checkout"
  wait
  cat "$o"
  sleep 3
done
rm -f "$o"
