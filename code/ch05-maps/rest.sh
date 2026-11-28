#!/bin/sh
# The chapter's other runs, in one go: instructions, ipcount, LRU.
cd "$(dirname "$0")"
./build.sh >/dev/null
mkdir -p out
./objdump-atomic.sh > out/objdump-atomic.txt 2>&1
./run-ipcount.sh > out/ipcount.txt 2>&1
./run-lru.sh > out/lru.txt 2>&1
tail -n +1 out/*.txt
