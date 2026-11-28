#!/bin/sh
# What one request costs: shop-load for SECONDS, RUNS times, with shopwatch
# attached; each run's counters are differences of two scrapes.
# Usage: ./run-cost.sh [RUNS] [SECONDS] [CUSTOMERS]
cd "$(dirname "$0")"; . ./lib.sh
runs=${1:-3}; s=${2:-30}; c=${3:-4}
d=$(mktemp -d); start_agent $d/agent
head -1 $d/agent
for r in $(seq "$runs"); do
  scrape >$d/before; cg_all >$d/cg-before
  shop-load 127.0.0.1:80 "$s" "$c" >$d/load
  scrape >$d/after; cg_all >$d/cg-after
  echo "== run $r: shop-load, $c customers, $s s"
  cat $d/load
  python3 cost.py $d/before $d/after $d/cg-before $d/cg-after $d/load
done
stop_agent; rm -rf $d
