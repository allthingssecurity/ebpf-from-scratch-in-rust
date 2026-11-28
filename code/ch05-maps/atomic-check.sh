#!/bin/sh
# Does the kernel crate with AtomicU64 build for each BPF CPU version?
# (war story 3: it didn't for the default CPU.) Each CPU version gets its
# own target folder, because core is rebuilt for it.
cd "$(dirname "$0")/atomic-try-ebpf"
. ~/.cargo/env
for cpu in generic v3 v4; do
  echo "== target-cpu=$cpu"
  flags="-C debuginfo=2 -C link-arg=--btf -C target-cpu=$cpu"
  dir=../../target-ebpf-$cpu
  if [ $cpu = generic ]; then   # the book's usual flags and folder
    flags="-C debuginfo=2 -C link-arg=--btf" dir=../../target-ebpf
  fi
  CARGO_TARGET_BPFEL_UNKNOWN_NONE_RUSTFLAGS="$flags" \
  CARGO_BUILD_TARGET_DIR=$dir \
    cargo build -q --release 2>&1 | grep -E "^error" |
    sort -u | head -5
  ls $dir/bpfel-unknown-none/release/atomic-try 2>/dev/null && echo "built"
done
