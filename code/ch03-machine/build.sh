#!/bin/sh
# Build chapter 3's two programs: sockfilter (load and attach by hand) and
# ebpfvm (our interpreter, checked against the kernel).
set -e
cd "$(dirname "$0")/sockfilter"
. ~/.cargo/env
cargo build -q --release
ls -l ../../target/release/sockfilter ../../target/release/ebpfvm
