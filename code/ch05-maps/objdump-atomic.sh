#!/bin/sh
# The instruction each counter compiled to, and what happens when the old
# value of an atomic add is used on the default CPU.
cd "$(dirname "$0")"
. ~/.cargo/env
O=../target-ebpf/bpfel-unknown-none/release/ctrbench
for p in count_plain count_atomic count_percpu; do
  echo "== $p"
  llvm-objdump -d --no-show-raw-insn $O | sed -n "/<$p>:/,/exit/p"
done
echo "== xadd-try (old value used), default CPU"
(cd xadd-try-ebpf && cargo build -q --release 2>&1 | head -20)
X=../target-ebpf/bpfel-unknown-none/release/xadd-try
[ -f $X ] && llvm-objdump -d --no-show-raw-insn $X | grep -i -E "lock|fetch|xadd"
