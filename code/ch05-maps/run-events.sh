#!/bin/sh
# Ring buffer against perf buffer: same events, same memory, three runs.
cd "$(dirname "$0")"
CALLS=${1:-1000000}
for kib in 16 256; do
  for run in 1 2 3; do
    for mode in ring perf; do
      sudo ../target/release/evbench $mode $CALLS $kib
    done
  done
done
