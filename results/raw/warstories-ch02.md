# War stories, chapter 2

(1 and 2 are OUTLINE.md war stories 1 and 2, from setting up ebpf1; the wrapper's message is re-captured in
results/raw/ch02-versions.txt.)

## 3. Capabilities are not enough for a tracepoint: tracefs

caps.sh runs the loaders as the normal user with only some capabilities (setpriv). hello with CAP_BPF and
CAP_PERFMON loaded its program and then failed with `Error: tracefs not found`. Aya finds a tracepoint's id by reading
`/sys/kernel/tracing/events/<category>/<name>/id`, and tracefs is mode 0700, owned by root (TRACEFS_DEFAULT_MODE in
fs/tracefs/inode.c). Aya treats an unreadable tracefs the same as a missing one, hence the message. Adding
CAP_DAC_READ_SEARCH (read any directory and file) made it work (second run, results/raw/ch02-caps.txt).

## 4. Our own error message lied

The same caps.sh run printed `error: the verifier said no` for sockfilter run with only CAP_NET_RAW. The verifier
never ran: `bpf(BPF_PROG_LOAD)` returned EPERM because `kernel.unprivileged_bpf_disabled = 2`. sockfilter mapped every
load failure to that message, and caps.sh's `tail -2` cut off the real line above it. sockfilter now passes the
kernel's error and log through unchanged.

## 5. A kprobe on vfs_fsync_range saw nothing: inlining

The one-liner `kprobe:vfs_fsync_range { @[comm] = count(); }` printed an empty map during a 10-second load test,
while `strace -c` on the backend had counted 4,620 fdatasync calls in 20 seconds (results/raw/ch01-strace-summary.txt).
fsync-check.sh made 20 fdatasync calls on each CPU and counted them at each level
(results/raw/ch02-fsync-check-first.txt, then ch02-fsync-check.txt): raw_syscalls (id 75), the kprobe on
`__x64_sys_fdatasync`, `do_fsync`, `ext4_sync_file` and `file_write_and_wait_range` all saw 20 on both CPUs;
`vfs_fsync` and `vfs_fsync_range` saw 0. Both are in /proc/kallsyms as global text symbols (`T`), `do_fsync` as a
local one (`t`). The compiler inlined vfs_fsync and vfs_fsync_range into do_fsync; the out-of-line copies exist for
other callers (they are exported), but the fsync path never calls them. The kernel's kprobes documentation says
kprobes do not follow inlined copies. The one-liners now use `ext4_sync_file`. Not a CPU problem this time: both CPUs
behaved the same.
