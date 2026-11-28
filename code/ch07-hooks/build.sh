#!/bin/sh
# Build every program of chapter 7 (kernel halves with nightly, loaders and
# test programs with stable). Run inside the VM.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
for k in *-ebpf; do (cd "$k" && cargo build -q --release); done
for u in hookbench syscall-bench sslsniff ndrec flaky; do
  [ -d "$u" ] && (cd "$u" && cargo build -q --release)
done
echo built
