#!/bin/sh
# The e2-medium's CPU bursting, seen from inside: rest, then run both vCPUs
# flat out (stress-ng, no shop) for SECONDS while cyclictest measures, in
# 10 s windows, the worst wake-up delay of a SCHED_FIFO thread on each vCPU.
# Usage: burst.sh [REST_SECONDS] [SECONDS]
REST=${1:-300}; SECS=${2:-240}
sleep "$REST"
stress-ng --cpu 2 --timeout "${SECS}s" >/dev/null 2>&1 &
t=0
while [ $t -lt "$SECS" ]; do
  m=$(sudo cyclictest -m -p 99 -t 2 -a -i 1000 -q -D 10 2>/dev/null |
      awk '/^T:/ {for (i = 1; i < NF; i++) if ($i == "Max:") printf "%s ", $(i+1)}')
  t=$((t + 10))
  echo "t=${t}s max wake-up us (cpu0 cpu1): $m"
done
wait
