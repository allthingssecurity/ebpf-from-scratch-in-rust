#!/bin/sh
# N runs of shop-load with the batch job and shopsched, each with runs.bt
# watching. Usage: runs.sh N [SECONDS]
cd "$(dirname "$0")/.."
N=${1:-5}; SECS=${2:-20}
for i in $(seq "$N"); do
  ./batch.sh $((SECS + 15))
  sudo ../target/release/shopsched >/tmp/shopsched.out 2>&1 &
  until grep -q attached /tmp/shopsched.out; do sleep 0.1; done
  sleep 3
  sudo timeout -s INT $((SECS + 1)) bpftrace why/runs.bt >/tmp/bt.out 2>&1 &
  sleep 1
  shop-load 127.0.0.1:80 "$SECS" 4 >/tmp/load.out
  wait $!
  sudo pkill -INT -x shopsched; sleep 1
  ./batch.sh stop
  echo "== run $i"
  grep -E "products|checkout" /tmp/load.out
  grep -E "enqueued|DEBUG" /tmp/shopsched.out
  grep -E "^@(cpu_us|long_runs|max_run_us|sched_yield)" /tmp/bt.out |
    sort -t: -k2 -n -r | awk '{print}' | head -60
  sleep 5
done
