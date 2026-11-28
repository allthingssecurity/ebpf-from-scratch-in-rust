#!/bin/sh
# Every bpf() and perf_event_open() call the loader makes, in order.
cd "$(dirname "$0")"
sudo strace -f -e trace=bpf,perf_event_open,ioctl -s 64 -X abbrev \
  ../target/release/corefield rust 2>&1 |
  grep -v -E "TCGETS|TIOCGWINSZ|FIONBIO"
