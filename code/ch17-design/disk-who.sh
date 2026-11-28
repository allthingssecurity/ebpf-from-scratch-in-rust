#!/bin/sh
# Who submits the disk writes while the shop is under load? Bytes queued
# per thread name, 20 s of shop-load, with bpftrace on the same tracepoint
# shopwatch uses.
sudo bpftrace -e 'tracepoint:block:block_bio_queue {
    @bytes[comm] = sum(args.nr_sector * 512); }
  interval:s:20 { exit(); }' >/tmp/disk-who.txt 2>&1 &
sleep 2
shop-load 127.0.0.1:80 18 4 | awk '$1 == "cart" || $1 == "checkout"'
wait
cat /tmp/disk-who.txt
