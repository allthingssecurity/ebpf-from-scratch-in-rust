#!/bin/sh
# The shop's throughput with a hook on a hot path: 20 s of shop-load (4
# customers) per run. Three rounds; each round runs every hook once, so a
# slow drift in the shop (its database grows) hits all hooks alike. Prints
# total req/s, checkout p99, how often the program ran and its bpf_stats cost.
cd "$(dirname "$0")"
B=$PWD/../target/release
HOOKS="none -
fentry tcp_sendmsg
kprobe tcp_sendmsg
raw_tp sys_enter
uprobe /lib/x86_64-linux-gnu/libc.so.6:malloc"
for r in 1 2 3; do
  echo "$HOOKS" | while read -r kind target; do
    out=$(sudo $B/hookbench "$kind" "$target" -- \
          shop-load 127.0.0.1:80 20 4 2>/dev/null)
    ep='$1 ~ /^(products|search|cart|checkout)$/'
    rps=$(echo "$out" | awk "$ep {s += \$3} END {printf \"%.1f\", s}")
    p99=$(echo "$out" | awk '$1 == "checkout" {print $5}')
    hits=$(echo "$out" | awk '/^hits/ {print $2}')
    cost=$(echo "$out" | awk '/^bpf_stats/ {print $6}' | tr -d '(')
    echo "round $r $kind $target: $rps req/s, checkout p99 $p99 ms," \
      "hits ${hits:-0}, ${cost:-0} ns/run"
  done
done
