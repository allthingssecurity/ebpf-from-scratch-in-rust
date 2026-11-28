#!/bin/sh
# Build every program in this chapter: the kernel halves on nightly (see
# rust-toolchain.toml in each), the loaders on stable.
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
for p in ctrbench evbench ipcount; do
  [ -d $p-ebpf ] || continue
  (cd $p-ebpf && cargo build -q --release)
  (cd $p && cargo build -q --release)
done
ls -l ../target/release/ctrbench ../target/release/evbench \
      ../target/release/ipcount 2>/dev/null
