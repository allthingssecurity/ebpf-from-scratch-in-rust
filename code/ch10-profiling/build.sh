#!/bin/sh
# Build the profiler: kernel half (nightly), then the loader that embeds it.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
(cd cpuprof-ebpf && cargo build -q --release)
(cd cpuprof && cargo build -q --release)
