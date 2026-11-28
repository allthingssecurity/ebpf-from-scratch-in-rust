#!/bin/sh
# Slow-query log: every statement on a quiet shop (summary only), then
# statements over 100 ms while the backup job runs.
# Usage: ./run-sqlslow.sh [SECONDS] [MB]
cd "$(dirname "$0")"; . ./lib.sh
s=${1:-20}; mb=${2:-16}
o=$(mktemp)
echo "######## quiet, threshold 0 ms"
start_tracer "$o" $T/sqlslow 0 "$((s + 1))"
shop-load 127.0.0.1:80 "$s" 4 >/dev/null
wait; cat "$o"
sleep 3
echo "######## backup job, threshold 100 ms"
start_tracer "$o" $T/sqlslow 100 "$((s + 1))"
./backup-job.sh "$s" "$mb" &
shop-load 127.0.0.1:80 "$s" 4 >/dev/null
wait; cat "$o"; rm -f "$o"
