#!/bin/sh
# How do the two libbpf versions get the kernel's BTF? Trace the system calls
# that touch /sys/kernel/btf/vmlinux. Run as root.
cd "$(dirname "$0")"
ls -l /sys/kernel/btf/vmlinux
for t in c/execsnoop-c ../target/release/execsnoop-rs; do
  echo "--- $t"
  strace -f -e trace=openat,read,mmap -o /tmp/btf.$$ $t 1 >/dev/null
  fd=$(grep 'btf/vmlinux' /tmp/btf.$$ | head -1 | sed 's/.*= //')
  grep 'btf/vmlinux' /tmp/btf.$$
  echo "reads from fd $fd: $(grep -c "read($fd," /tmp/btf.$$)," \
    "bytes: $(grep "read($fd," /tmp/btf.$$ | sed 's/.*= //' | paste -sd+ | bc)"
  grep -E "mmap\(NULL, [0-9]+, PROT_READ, MAP_PRIVATE, $fd," /tmp/btf.$$
done
rm -f /tmp/btf.$$
