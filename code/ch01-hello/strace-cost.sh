#!/bin/sh
# What does watching the shop's backend cost? shop-load for 20 s, three ways,
# three rounds: nothing attached; strace stopping at every syscall of the
# backend (-c only counts, the cheapest way to run it); bpftrace counting the
# same syscalls from the kernel.
PID=$(systemctl show -p MainPID --value shop-backend)
for i in 1 2 3; do
  echo "=== round $i: nothing attached"
  shop-load 127.0.0.1:80 20 4

  echo "=== round $i: strace -f -c -p $PID"
  sudo strace -f -c -o /tmp/strace-sum.txt -p "$PID" &
  sleep 2
  shop-load 127.0.0.1:80 20 4
  sudo pkill -INT -x strace; wait
  echo "strace counted: $(grep total /tmp/strace-sum.txt)"

  echo "=== round $i: bpftrace, raw_syscalls:sys_enter for pid $PID"
  sudo bpftrace -q -e "tracepoint:raw_syscalls:sys_enter
    /pid == $PID/ { @syscalls = count(); }" &
  sleep 4
  shop-load 127.0.0.1:80 20 4
  sudo pkill -INT -x bpftrace; wait
done
