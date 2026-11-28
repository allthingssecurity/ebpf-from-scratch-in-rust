#!/bin/sh
# Runs inside the lab VM: four bpftrace one-liners while the shop is busy.
# Each runs for 10 seconds next to a 12-second shop-load.
# Usage: oneliners.sh [fsync]   (fsync: only the last two)
run() {
  shop-load 127.0.0.1:80 12 4 >/dev/null &
  sleep 1
  echo "\$ sudo bpftrace -e '$1'"
  sudo bpftrace -q -e "$1 interval:s:10 { exit(); }"
  wait
  echo
}
if [ "$1" != fsync ]; then
# Syscalls per process. raw_syscalls, not syscalls:sys_enter_*, which on
# this kernel misses calls made on CPU 1 (chapter 1).
run 'tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }'
# Who opens TCP connections to whom?
run 'kprobe:tcp_connect { @[comm] = count(); }'
fi
# Who asks the kernel to flush files to disk? (vfs_fsync_range would be
# the obvious hook, but on this kernel the fsync path inlines it: see
# fsync-check.sh. ext4_sync_file is what the ext4 root disk calls.)
run 'kprobe:ext4_sync_file { @[comm] = count(); }'
# How long does each flush take, in microseconds?
run 'kprobe:ext4_sync_file { @s[tid] = nsecs; }
     kretprobe:ext4_sync_file /@s[tid]/ {
       @us = hist((nsecs - @s[tid]) / 1000); delete(@s[tid]); }'
