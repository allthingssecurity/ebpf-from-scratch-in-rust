#!/bin/sh
# Every experiment the chapter quotes, outputs in out/.
# Usage: ./run-all.sh [fp]   (fp: skip the runs without frame pointers)
cd "$(dirname "$0")"
mkdir -p out
./build.sh || exit 1
# Whatever happens, leave the shop as we found it.
trap './fp-shop.sh off > out/fp-off.txt 2>&1' EXIT
./check-pmu.sh > out/pmu.txt 2>&1
./cpu-busy.sh > out/cpu-busy.txt 2>&1
if [ "$1" != fp ]; then
  ./run-profile.sh 49 20 8 > out/profile-nofp.txt 2>&1
  cp cpuprof.folded out/cpuprof-nofp.folded
fi
./fp-shop.sh on > out/fp-on.txt 2>&1
./run-profile.sh 49 20 8 > out/profile.txt 2>&1
cp cpuprof.folded cpuprof.svg out/
./run-perf.sh 49 20 > out/perf.txt 2>&1
./run-overhead.sh 20 8 > out/overhead.txt 2>&1
