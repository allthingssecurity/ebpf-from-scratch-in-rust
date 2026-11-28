#!/bin/sh
# Which kernel functions may an eBPF program make fail?
sudo cat /sys/kernel/debug/error_injection/list > /tmp/ei-list
L=/tmp/ei-list
echo "entries on the error injection list: $(wc -l < $L)"
echo "  64-bit system call entry points (__x64_sys_*): $(grep -c '^__x64_sys_' $L)"
echo "  32-bit system call entry points (__ia32_*):    $(grep -c '^__ia32_' $L)"
echo "  inner syscall bodies (__do_sys_*):              $(grep -c '^__do_sys_' $L)"
echo "  everything else:"
grep -v -E '^__(x64|ia32|do)_' $L | sed 's/^/    /'
echo "functions a kprobe could attach to: \
$(sudo cat /sys/kernel/tracing/available_filter_functions | wc -l)"
grep -E '^__x64_sys_(fsync|fdatasync|openat|connect|write)\b' $L
for f in vfs_fsync vfs_fsync_range do_fsync ext4_sync_file; do
  grep -q "^$f\b" $L && echo "$f: injectable" || echo "$f: not on the list"
done
rm -f $L
