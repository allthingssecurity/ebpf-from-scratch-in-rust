#!/bin/sh
# Build both halves, start the counter, and run 20 commands once it is attached.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
(cd hello-ebpf && cargo build -q --release)   # nightly, see rust-toolchain.toml
(cd hello && cargo build -q --release)
out=$(mktemp)
sudo ../target/release/hello 5 >"$out" &
# Wait for the loader to say it is attached; a fixed sleep was not enough on
# a 1 GB VM with a cold disk cache (OUTLINE.md, war story 3).
until grep -q counting "$out"; do sleep 0.1; done
bash -c 'for i in $(seq 10); do ls >/dev/null; date >/dev/null; done'
wait
cat "$out"; rm -f "$out"
