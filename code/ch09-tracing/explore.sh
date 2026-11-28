#!/bin/sh
# Quick looks used while writing the chapter: run a bpftrace file while the
# shop is under load.  Usage: ./explore.sh FILE.bt [SECONDS]
cd "$(dirname "$0")"
s=${2:-5}
sudo timeout $((s + 2)) bpftrace -q "$1" &
sleep 2
shop-load 127.0.0.1:80 "$s" 4 >/dev/null
wait
