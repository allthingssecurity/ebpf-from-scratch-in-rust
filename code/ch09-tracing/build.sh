#!/bin/sh
# Build the chapter's tools: kernel halves (nightly) first, then the loaders,
# which embed them.  Usage: ./build.sh [TOOL ...]  (default: all four)
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
[ $# -gt 0 ] || set -- reqlat fsynclat sqlslow flightrec
for t in "$@"; do
  (cd "$t-ebpf" && cargo build -q --release)
  (cd "$t" && cargo build -q --release)
done
