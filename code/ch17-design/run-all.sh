#!/bin/sh
# Every experiment of the chapter, in the order the text uses them.
cd "$(dirname "$0")"
./build.sh || exit 1
./cpu-check.sh   >../../ch17-cpu-check.txt 2>&1
./run-cost.sh 3 30 4 >../../ch17-cost.txt 2>&1
./disk-who.sh    >../../ch17-disk-who.txt 2>&1
for i in 1 2 3; do ./upgrade.sh; done >../../ch17-upgrade.txt 2>&1
./overhead.sh    >../../ch17-overhead.txt 2>&1
