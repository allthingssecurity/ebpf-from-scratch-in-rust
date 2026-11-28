#!/bin/sh
# Play customers from many addresses: one request to the shop from each of
# 127.0.0.FIRST .. 127.0.0.LAST (all of 127.0.0.0/8 is loopback), REPEAT
# times, pinned to CPU so we can check the hook sees both CPUs.
# Usage: clients.sh PREFIX FIRST LAST REPEAT CPU    (PREFIX like 127.0.0)
pfx=$1 first=$2 last=$3 repeat=$4 cpu=$5
ok=0 fail=0
for r in $(seq "$repeat"); do
  for i in $(seq "$first" "$last"); do
    if taskset -c "$cpu" curl -s -o /dev/null -m 2 --interface "$pfx.$i" \
         http://127.0.0.1/products; then ok=$((ok+1)); else fail=$((fail+1)); fi
  done
done
echo "clients $pfx.$first-$last x$repeat on CPU $cpu: $ok ok, $fail failed"
