#!/bin/sh
# Does the VM itself stop? cyclictest runs a SCHED_FIFO thread on each vCPU
# that wakes every 1 ms; no Linux scheduling class can delay it, so a large
# wake-up latency means the vCPU was not running at all. Runs MODE (a
# round.sh mode) with cyclictest alongside. Usage: hiccup.sh MODE
cd "$(dirname "$0")/.."
sudo cyclictest -m -p 99 -t 2 -a -i 1000 -h 400 -q -D 40 >/tmp/ct.out 2>&1 &
c=$!
sleep 2
./round.sh "hc" 20 "$1" | grep -E "mode|^products|rescued"
sudo kill -INT $c 2>/dev/null; wait $c
grep -E "^# (Min|Avg|Max) Latencies|^# Histogram Overflows" /tmp/ct.out
echo "wake-ups later than 20 ms, per vCPU (us bucket: count):"
awk '!/^#/ && $1 >= 20000 {print}' /tmp/ct.out | head
awk '/^# Histogram Overflow at cycle/ {print}' /tmp/ct.out | head -3
