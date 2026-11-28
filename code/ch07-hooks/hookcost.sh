#!/bin/sh
# What does each kind of hook add to one write(2) to /dev/null?
# Every hook runs the same program (one per-CPU counter increment). The
# benchmark is pinned to CPU 0, the CPU every hook fires on (see cpu-check.sh).
# Prints the raw runs, then one summary line per hook. NOSTATS=1 runs them
# with the kernel's run-time statistics off.
cd "$(dirname "$0")"
B=$PWD/../target/release
RUNS=${RUNS:-3}; CALLS=${CALLS:-1000000}
raw=$(mktemp)
while read -r kind target; do
  for r in $(seq "$RUNS"); do
    echo "== $kind $target run $r"
    sudo ${NOSTATS:+NOSTATS=1} $B/hookbench "$kind" "$target" -- \
      taskset -c 0 $B/syscall-bench write "$CALLS" 2>/dev/null
  done
done >"$raw" <<HOOKS
none -
kprobe __x64_sys_write
kretprobe __x64_sys_write
fentry __x64_sys_write
fexit __x64_sys_write
tracepoint syscalls/sys_enter_write
raw_tp sys_enter
tp_btf sys_enter
uprobe $B/syscall-bench:bench_write
uretprobe $B/syscall-bench:bench_write
perf_event 1000
HOOKS
cat "$raw"
echo
# ns/call: min, median, max over the runs; bpf_stats: ns per program run.
awk '/^== /{k=$2} /ns\/call/{v[k]=v[k]" "$4}
     /bpf_stats/{gsub(/\(/,"",$6); s[k]=s[k]" "$6}
     END{for(k in v) print k, v[k], "|", s[k]}' "$raw" |
  sort | while read -r line; do echo "$line"; done
rm -f "$raw"
