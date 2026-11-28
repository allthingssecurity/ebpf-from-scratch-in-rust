#!/bin/sh
# Count 2 x CALLS getppid() calls three ways (and once with nothing
# attached), modes taking turns over ROUNDS rounds; three runs.
cd "$(dirname "$0")"
nproc; grep -m1 "model name" /proc/cpuinfo
for run in 1 2 3; do
  echo "-- run $run"
  sudo ../target/release/ctrbench ${1:-500000} ${2:-10}
done
