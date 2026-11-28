#!/bin/sh
# Build the chapter: the Rust kernel half (nightly), the C kernel half
# (clang, against the 6.8 kernel's vmlinux.h), and the loader (stable).
# Needs the generated files: run setup-tools.sh, fetch-btf.sh and
# gen-bindings.sh first (all.sh runs everything in order).
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
(cd corefield-ebpf && cargo build -q --release)
clang -O2 -g -target bpf -I btf -c corefield-c/corefield.bpf.c \
  -o corefield-c/corefield.bpf.o
(cd corefield && cargo build -q --release)
ls -l ../target-ebpf/bpfel-unknown-none/release/corefield \
  corefield-c/corefield.bpf.o ../target/release/corefield
