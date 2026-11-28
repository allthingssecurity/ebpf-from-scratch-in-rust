#!/bin/sh
# Build both halves of xdpdrop (the kernel half needs nightly, see
# xdpdrop-ebpf/rust-toolchain.toml).
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
(cd xdpdrop-ebpf && cargo build -q --release)
(cd xdpdrop && cargo build -q --release)
ls -l ../target/release/xdpdrop
