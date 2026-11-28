#!/bin/sh
# Does each hook see every call? Run 100,000 writes pinned to CPU 0, then to
# CPU 1, and compare the hits on each CPU (war story 5 in OUTLINE.md).
cd "$(dirname "$0")"
B=$PWD/../target/release
while read -r kind target; do
  for cpu in 0 1; do
    printf "%-10s %-24s writes on CPU %s -> " "$kind" "$target" "$cpu"
    sudo $B/hookbench "$kind" "$target" -- \
      taskset -c $cpu $B/syscall-bench write 100000 2>/dev/null | grep hits
  done
done <<HOOKS
kprobe __x64_sys_write
fentry __x64_sys_write
tracepoint syscalls/sys_enter_write
raw_tp sys_enter
tp_btf sys_enter
uprobe $B/syscall-bench:bench_write
HOOKS
uname -r
