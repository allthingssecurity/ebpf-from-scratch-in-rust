#!/bin/sh
# Rust bindings for task_struct from two kernels' BTF (run fetch-btf.sh
# first). aya-tool runs bpftool and bindgen for us.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
aya-tool generate task_struct > corefield-ebpf/src/vmlinux_70.rs
aya-tool generate --btf btf/vmlinux-6.8 task_struct \
  > corefield-ebpf/src/vmlinux_68.rs
wc -l corefield-ebpf/src/vmlinux_*.rs
grep -n "pub struct task_struct {" corefield-ebpf/src/vmlinux_70.rs
