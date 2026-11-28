#!/bin/sh
# What the build produced: the object bpf-linker wrote, taken apart.
cd "$(dirname "$0")"
B=/usr/local/sbin/bpftool
O=../target-ebpf/bpfel-unknown-none/release/corefield
C=corefield-c/corefield.bpf.o
echo "### file"; file $O; ls -l $O
echo "### sections"; llvm-objdump -h $O
echo "### symbols"; llvm-readelf -s $O | grep -v -E " (FILE|SECTION|NOTYPE) "
echo "### relocations"; llvm-readelf -r $O
echo "### license"; llvm-objdump -s -j license $O
echo "### code of tgid_70"
llvm-objdump -d -r --no-show-raw-insn $O | sed -n '/<tgid_70>:/,/exit/p'
echo "### code of tgid_68"
llvm-objdump -d -r --no-show-raw-insn $O | sed -n '/<tgid_68>:/,/exit/p'
echo "### BTF"
$B btf dump file $O | grep -E "^\[[0-9]+\] (FUNC|DATASEC|VAR) " | head -20
echo "### C object: sections, code, CO-RE relocations"
llvm-objdump -h $C
llvm-objdump -d -r --no-show-raw-insn $C | sed -n '/<tgid_core>:/,/exit/p'
llvm-readelf -r $C
