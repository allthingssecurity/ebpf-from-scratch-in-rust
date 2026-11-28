#!/bin/sh
# Who calls malloc while the shop is under load? Counts calls per process
# name for 10 s of shop-load.
sudo timeout 13 bpftrace -q -e '
  uprobe:/lib/x86_64-linux-gnu/libc.so.6:malloc { @[comm] = count(); }' &
sleep 2
shop-load 127.0.0.1:80 10 4 | awk 'NR > 1 {s += $3} END {print "req/s", s}'
wait
