#!/bin/sh
# Build shopwatch: the kernel half (nightly) first, then the loader, which
# embeds it.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
(cd shopwatch-ebpf && cargo build -q --release)
(cd shopwatch && cargo build -q --release)
ls -l ../target/release/shopwatch
