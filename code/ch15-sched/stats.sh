#!/bin/sh
# What shopsched's callbacks cost: kernel run-time statistics for each
# program during 20 s of shop-load with the batch job running.
cd "$(dirname "$0")"
./batch.sh 35
sudo sysctl -q kernel.bpf_stats_enabled=1
sudo ../target/release/shopsched >/tmp/shopsched.out 2>&1 &
until grep -q attached /tmp/shopsched.out; do sleep 0.1; done
shop-load 127.0.0.1:80 20 4 | grep -E "endpoint|products|checkout"
sudo /usr/local/sbin/bpftool prog show | grep -A0 "name shop_" |
  awk '{print $4, $0}' | grep -o "^shop_[a-z_]*\|run_time_ns [0-9]*\|run_cnt [0-9]*" |
  paste - - - | awk '{printf "%-16s %9d runs %7.0f ns/run\n", $1, $5, $3/($5?$5:1)}'
sudo pkill -INT -x shopsched; sleep 1
sudo sysctl -q kernel.bpf_stats_enabled=0
./batch.sh stop
cat /tmp/shopsched.out
