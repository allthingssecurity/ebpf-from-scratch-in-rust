#!/bin/sh
# Load the shop with and without the backup job running next to it.
# Usage: ./incident.sh [SECONDS] [CUSTOMERS] [MB]
cd "$(dirname "$0")"
s=${1:-30}; c=${2:-4}; mb=${3:-256}
echo "== shop-load, $c customers, $s s, quiet machine"
shop-load 127.0.0.1:80 "$s" "$c"
sleep 5
echo "== shop-load, $c customers, $s s, backup job writing ${mb} MB files"
./backup-job.sh "$((s + 2))" "$mb" &
sleep 2
shop-load 127.0.0.1:80 "$s" "$c"
wait
