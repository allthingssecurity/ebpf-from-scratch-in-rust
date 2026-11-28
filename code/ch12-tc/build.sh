#!/bin/sh
# Build the chapter's three tools, kernel halves first (nightly).
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
for tool in egressguard dscpmark tclb; do
  (cd $tool-ebpf && cargo build -q --release)
  (cd $tool && cargo build -q --release)
done
ls -l ../target/release/egressguard ../target/release/dscpmark \
  ../target/release/tclb
