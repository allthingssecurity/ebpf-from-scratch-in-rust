#!/bin/sh
# Build warden: the kernel half (nightly), then the loader (stable).
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
(cd warden-ebpf && cargo build -q --release)
(cd warden && cargo build -q --release)
ls -l ../target-ebpf/bpfel-unknown-none/release/warden ../target/release/warden
