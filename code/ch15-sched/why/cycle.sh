#!/bin/sh
# Is the slow mode the scheduler or the machine? Repeats, N times: two
# speed probes with nothing else running, the shop alone, the shop with
# the batch job under shopsched. One line per cycle. Usage: cycle.sh N
cd "$(dirname "$0")/.."
N=${1:-10}; S=15
probe() {
  taskset -c 0 stress-ng --cpu 1 --cpu-method "$1" -t 4 --metrics-brief 2>&1 |
    awk '/metrc/ && $4 == "cpu" {print $(NF-1)}'
}
load() { shop-load 127.0.0.1:80 $S 4 | awk '/^products/ {print $3}'; }
echo "time      int64  matrixprod  quiet-req/s  scx-req/s  rescued"
for i in $(seq "$N"); do
  a=$(probe int64); b=$(probe matrixprod)
  q=$(load)
  ./batch.sh $((S + 10))
  sudo ../target/release/shopsched >/tmp/shopsched.out 2>&1 &
  until grep -q attached /tmp/shopsched.out; do sleep 0.1; done
  sleep 2
  x=$(load)
  sudo pkill -INT -x shopsched; sleep 1
  ./batch.sh stop
  r=$(awk '/enqueued/ {print $8}' /tmp/shopsched.out | tr -d ,)
  echo "$(date +%H:%M:%S) $a $b $q $x $r"
  sleep 3
done
