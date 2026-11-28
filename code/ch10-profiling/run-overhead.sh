#!/bin/sh
# What does the profiler cost? shop-load requests per second, 3 runs each,
# without it and with it at 49 Hz and 999 Hz.
# Usage: [HZS="none 49 999"] ./run-overhead.sh [SECONDS] [CUSTOMERS]
cd "$(dirname "$0")"; . ./lib.sh
s=${1:-20}; c=${2:-8}
# Rounds alternate the settings, so a slow minute on the VM hits all of them.
for run in 1 2 3; do
  for hz in ${HZS:-none 49 999}; do
    if [ $hz != none ]; then
      sudo $T/cpuprof "$hz" "$((s + 2))" /tmp/overhead.folded >/tmp/overhead.out &
      sleep 1
    fi
    shop-load 127.0.0.1:80 "$s" "$c" | awk -v h=$hz -v r=$run '
      NR > 1 { n += $2 } END { printf "%-5s run %d  %6.1f req/s\n", h, r, n / '"$s"' }'
    wait
    [ $hz != none ] && grep -E "samples,|ran" /tmp/overhead.out
    sleep 2
  done
done
