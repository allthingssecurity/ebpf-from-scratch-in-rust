#!/bin/sh
# Per-endpoint latency while shop-load plays 4 customers.
# Usage: ./run-reqlat.sh [SECONDS] [CPUS] [MB]
#   CPUS: e.g. 1 to pin the shop to CPU 1, or - for both
#   MB: run the backup job (files of MB megabytes) at the same time
cd "$(dirname "$0")"; . ./lib.sh
s=${1:-20}
pin=${2:--}; mb=$3
[ "$pin" != - ] && pin_shop "$pin"
o=$(mktemp)
start_tracer "$o" $T/reqlat "$((s + 2))"
[ -n "$mb" ] && ./backup-job.sh "$s" "$mb" &
echo "== shop-load (the client's view)"
shop-load 127.0.0.1:80 "$s" 4
wait
echo "== reqlat (inside shop-backend)"
cat "$o"; rm -f "$o"
[ "$pin" != - ] && pin_shop 0,1
true
