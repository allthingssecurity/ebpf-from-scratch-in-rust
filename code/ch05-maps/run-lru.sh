#!/bin/sh
# 300 clients, a table of 64 (then 1024): the LRU map stays within bounds.
cd "$(dirname "$0")"
for max in 64 1024; do
  sudo rm -rf /sys/fs/bpf/shop
  out=$(mktemp)
  sudo MAX_CLIENTS=$max ../target/release/ipcount 15 >"$out" 2>&1 &
  until grep -q counting "$out"; do sleep 0.1; done
  ./clients.sh 127.0.1 1 150 1 0 &
  ./clients.sh 127.0.2 1 150 1 1
  wait
  until grep -q "in the table" "$out"; do sleep 0.5; done
  grep "in the table" "$out"
  sudo /usr/local/sbin/bpftool map show pinned /sys/fs/bpf/shop/CLIENTS |
    head -1
done
sudo rm -rf /sys/fs/bpf/shop
