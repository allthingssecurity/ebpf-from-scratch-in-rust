#!/bin/sh
# What do the tracers cost the shop? Requests per second (all endpoints)
# from shop-load, 3 runs of SECONDS each, with nothing attached and with
# each tracer.  Usage: [TOOLS="none sqlslow"] ./run-overhead.sh [SECONDS] [CUSTOMERS]
cd "$(dirname "$0")"; . ./lib.sh
s=${1:-20}; c=${2:-4}
o=$(mktemp)
for tool in ${TOOLS:-none reqlat fsynclat sqlslow flightrec}; do
  for run in 1 2 3; do
    case $tool in
      none) ;;
      sqlslow) start_tracer "$o" $T/sqlslow 1000 "$((s + 2))" ;;
      flightrec) start_tracer "$o" $T/flightrec 100000 "$((s + 2))" /dev/null ;;
      *) start_tracer "$o" $T/$tool "$((s + 2))" ;;
    esac
    shop-load 127.0.0.1:80 "$s" "$c" | awk -v t=$tool -v r=$run '
      NR > 1 { n += $2; if ($1 == "search") p = $4 }
      END { printf "%-10s run %d  %6.1f req/s  search p50 %6.2f ms\n", t, r, n / '"$s"', p }'
    wait
    sleep 2
  done
done
rm -f "$o"
