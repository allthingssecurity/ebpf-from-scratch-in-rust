#!/bin/sh
# Build the scheduler: clang compiles bpf/shopsched.bpf.c inside cargo's
# build script (libbpf-cargo), then the Rust loader is compiled.
# bpf/scx/ holds tools/sched_ext/include/scx from Linux v7.0, unchanged.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
[ -s bpf/vmlinux.h ] || sudo /usr/local/sbin/bpftool btf dump file \
  /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
(cd shopsched && cargo build --release 2>&1 | grep -v "^ *Compiling" || true)
ls -l ../target/release/shopsched
