#!/bin/sh
# Build both tools of chapter 16. Run inside the VM.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
for t in bpfaudit scribble; do
  (cd $t-ebpf && cargo build -q --release)   # nightly, rust-toolchain.toml
  (cd $t && cargo build -q --release)
done
ls -l ../target/release/bpfaudit ../target/release/scribble \
  ../target/release/scribble-target
