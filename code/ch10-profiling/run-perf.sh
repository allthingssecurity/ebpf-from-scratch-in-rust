#!/bin/sh
# The same profile with perf, for comparison.  Usage: ./run-perf.sh [HZ] [SECONDS]
cd "$(dirname "$0")"
hz=${1:-49}; s=${2:-20}
shop-load 127.0.0.1:80 "$((s + 2))" 8 >/dev/null &
sleep 1
sudo perf record -q -F "$hz" -a -g -o /tmp/perf.data -- sleep "$s" 2>&1
wait
sudo perf report -i /tmp/perf.data --stdio --no-children --sort comm,sym \
  2>/dev/null | grep -E "^ +[0-9]" | head -15
