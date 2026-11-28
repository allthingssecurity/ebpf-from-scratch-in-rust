#!/bin/sh
# Chapter 4's experiments. Writes everything the chapter quotes to out/.
#  1. load every parser variant, keep the verifier's logs
#  2. run the good parser (hdrparse) on hand-made packets (test run)
#  3. attach it to lo while the shop is under load; check both CPUs
#  4. chapter 3's filter and broken variants: our toy verifier vs the kernel
#  5. the compiled code of the programs the text discusses
# Usage: run.sh [check|test|lo|toy|disasm]   (no argument: all of them)
set -e
cd "$(dirname "$0")"
./build.sh >/dev/null
bin=../target/release
OBJ=../target-ebpf/bpfel-unknown-none/release/parsers
mkdir -p out
want() { [ -z "$1" ] || [ "$1" = "$2" ]; }

if want "$1" check; then
  echo '$ sudo ./parsers check' >out/ch04-check.txt
  sudo $bin/parsers check >>out/ch04-check.txt 2>&1
fi
if want "$1" test; then
  echo '$ sudo ./parsers test' >out/ch04-test.txt
  sudo $bin/parsers test >>out/ch04-test.txt 2>&1
fi
if want "$1" lo; then
  # Generic XDP on lo runs on the CPU that sends the packet (loopback
  # delivers in the sender's softirq), so test each CPU on its own.
  for cpu in 0 1; do
    sudo $bin/parsers lo 4 >out/lo.tmp 2>&1 &
    until grep -q attached out/lo.tmp; do sleep 0.1; done
    for i in $(seq 20); do
      taskset -c $cpu curl -s -o /dev/null http://127.0.0.1/products
    done
    wait
    { echo "--- 20 x curl http://127.0.0.1/products on CPU $cpu"
      cat out/lo.tmp; } >>out/cpu.tmp
  done
  sudo $bin/parsers lo 20 >out/lo.tmp 2>&1 &
  until grep -q attached out/lo.tmp; do sleep 0.1; done
  shop-load 127.0.0.1:80 15 4 >out/load.tmp
  wait
  { echo '$ sudo ./parsers lo 20   # while: shop-load 127.0.0.1:80 15 4'
    cat out/lo.tmp
    echo "--- shop-load, meanwhile:"; cat out/load.tmp
    cat out/cpu.tmp; } >out/ch04-lo.txt
  rm -f out/*.tmp
fi
if want "$1" toy; then
  echo '$ sudo ./toyverify' >out/ch04-toy.txt
  sudo $bin/toyverify >>out/ch04-toy.txt 2>&1
fi
if want "$1" disasm; then
  for p in nocheck check slice nullunwrap optint; do
    llvm-objdump-18 -d --no-show-raw-insn --disassemble-symbols=$p $OBJ |
      tail -n +6
  done >out/ch04-disasm.txt 2>&1
  llvm-objdump-18 -d --no-show-raw-insn -j .text.unlikely. $OBJ |
    tail -n +5 >>out/ch04-disasm.txt 2>&1
fi
ls out
