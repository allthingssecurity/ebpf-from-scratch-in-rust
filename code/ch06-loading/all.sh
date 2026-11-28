#!/bin/sh
# Run every step of the chapter, each into out/STEP.txt, and keep going
# when one fails (its error is material too).
cd "$(dirname "$0")"
mkdir -p out
for s in setup-tools fetch-btf gen-bindings build elf stable strace jit musl
do
  echo "##### $s"
  ./$s.sh > out/$s.txt 2>&1
  echo "exit $?"
done
