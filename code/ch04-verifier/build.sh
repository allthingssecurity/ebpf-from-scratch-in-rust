#!/bin/sh
# Build chapter 4's programs: the parsers (kernel half on nightly, see
# parsers-ebpf/rust-toolchain.toml), their loader, and the toy verifier.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
(cd parsers-ebpf && cargo build -q --release)
(cd parsers && cargo build -q --release)
if [ -f toyverify/Cargo.toml ]; then (cd toyverify && cargo build -q --release); fi
ls -l ../target-ebpf/bpfel-unknown-none/release/parsers ../target/release/parsers
