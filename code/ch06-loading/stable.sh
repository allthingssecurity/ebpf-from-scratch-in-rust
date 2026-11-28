#!/bin/sh
# Why nightly: build the kernel half with the stable toolchain instead.
cd "$(dirname "$0")/corefield-ebpf"
. ~/.cargo/env
rustc +stable --print target-list | grep bpf
rustup +stable target add bpfel-unknown-none 2>&1
# Stable cargo can't build core from source, so it looks for a prebuilt
# core for this target, which doesn't exist:
cargo +stable build --release 2>&1 | grep -v -E "^ *Compiling" | head -14
echo "### the link step on nightly"
touch src/main.rs
cargo rustc --release -q -- --print link-args 2>&1 | tr ' ' '\n' |
  grep -E "bpf-linker|^\"?--|\.o\"?$|cpu|btf" | head -20
