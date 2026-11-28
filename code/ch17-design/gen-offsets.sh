#!/bin/sh
# Regenerate shopwatch-ebpf/src/offsets.rs for the running kernel.
set -e
cd "$(dirname "$0")"
/usr/local/sbin/bpftool -j btf dump file /sys/kernel/btf/vmlinux |
  python3 offsets.py file.f_path > shopwatch-ebpf/src/offsets.rs
cat shopwatch-ebpf/src/offsets.rs
