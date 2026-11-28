#!/bin/sh
# One-time setup for chapter 15, inside the VM: the batch job's tool, the
# kernel's types for the C scheduler, and the batch slice itself.
set -e
cd "$(dirname "$0")"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq stress-ng rt-tests >/dev/null
stress-ng --version
# libbpf-cargo formats the skeleton it generates with rustfmt (chapter 8).
rustup component add rustfmt 2>&1 | tail -1
# vmlinux.h: every type of the running kernel, as C, from its BTF.
sudo /usr/local/sbin/bpftool btf dump file /sys/kernel/btf/vmlinux format c \
  > bpf/vmlinux.h
wc -l bpf/vmlinux.h
# A slice for nightly jobs; systemd creates its cgroup while it is active.
sudo systemctl start batch.slice
ls -d /sys/fs/cgroup/batch.slice
