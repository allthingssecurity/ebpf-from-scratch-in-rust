#!/bin/sh
# Profile the busy shop: CUSTOMERS customers for SECONDS, sampled at HZ.
# Writes cpuprof.folded and cpuprof.svg here.
# Usage: ./run-profile.sh [HZ] [SECONDS] [CUSTOMERS]
cd "$(dirname "$0")"; . ./lib.sh
hz=${1:-49}; s=${2:-20}; c=${3:-8}
[ -d ~/FlameGraph ] || git clone -q --depth 1 \
  https://github.com/brendangregg/FlameGraph ~/FlameGraph
shop-load 127.0.0.1:80 "$((s + 2))" "$c" >/dev/null &
sleep 1
sudo $T/cpuprof "$hz" "$s" cpuprof.folded
wait
~/FlameGraph/flamegraph.pl --title "shop under load, $hz Hz" \
  --width 1000 cpuprof.folded > cpuprof.svg
# How many of the backend's samples have score, search, handle on the stack?
grep '^shop-backend;' cpuprof.folded | awk '{ n += $NF }
  /;shop_backend::score[; ]/ { s += $NF }
  /;shop_backend::search[; ]/ { q += $NF }
  /;shop_backend::handle[; ]/ { h += $NF }
  END { printf "shop-backend: %d samples; with score %d (%.1f%%), ", n, s,
        100 * s / n; printf "search %d, handle %d\n", q, h }'
