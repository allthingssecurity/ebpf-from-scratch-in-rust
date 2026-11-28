#!/bin/sh
# Build the chapter's two tools, kernel halves first (nightly).
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
for tool in fsyncfail paydelay; do
  [ -f $tool-ebpf/src/main.rs ] || continue
  (cd $tool-ebpf && cargo build -q --release)
  (cd $tool && cargo build -q --release)
done
ls -l ../target/release/fsyncfail ../target/release/paydelay 2>/dev/null || true
