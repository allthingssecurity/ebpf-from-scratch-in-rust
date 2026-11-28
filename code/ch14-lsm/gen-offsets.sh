#!/bin/sh
# Regenerate warden-ebpf/src/offsets.rs for the running kernel.
set -e
cd "$(dirname "$0")"
/usr/local/sbin/bpftool -j btf dump file /sys/kernel/btf/vmlinux |
  python3 offsets.py file.f_mode file.f_flags file.f_path \
    task_struct.tgid task_struct.real_parent task_struct.comm \
    task_struct.cgroups css_set.dfl_cgrp cgroup.kn kernfs_node.name \
  > warden-ebpf/src/offsets.rs
cat warden-ebpf/src/offsets.rs
