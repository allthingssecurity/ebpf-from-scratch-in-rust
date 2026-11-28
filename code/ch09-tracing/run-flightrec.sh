#!/bin/sh
# The flight recorder: 45 s of load; the backup job starts at t=15 s.
# Usage: ./run-flightrec.sh [THRESHOLD_MS] [MB]
cd "$(dirname "$0")"; . ./lib.sh
th=${1:-250}; mb=${2:-16}
o=$(mktemp)
start_tracer "$o" $T/flightrec "$th" 45 /tmp/flightrec-dump.txt
shop-load 127.0.0.1:80 44 4 >/dev/null &
sleep 15; ./backup-job.sh 20 "$mb"
wait
cat "$o"; rm -f "$o"
