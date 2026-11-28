#!/bin/sh
# Runs inside the lab VM: a cold build of chapter 1's two halves into fresh
# target folders, timed. Prints seconds and peak memory of the biggest process.
. ~/.cargo/env
cd ~/code/ch01-hello
for half in hello-ebpf hello; do
  t=$(mktemp -d)
  ( cd $half && CARGO_TARGET_DIR=$t /usr/bin/time -f "$half: %e s, %M KB" \
      cargo build -q --release --offline ) 2>&1 | tail -1
  rm -rf "$t"
done
