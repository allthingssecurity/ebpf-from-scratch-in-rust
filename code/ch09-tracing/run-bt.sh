#!/bin/sh
# The same questions with bpftrace, during the incident (shop-load plus the
# backup job).  Usage: ./run-bt.sh [SECONDS] [MB]
cd "$(dirname "$0")"
s=${1:-15}; mb=${2:-16}
incident() {  # run a tracer command for s seconds with the incident going
  ./backup-job.sh "$((s + 3))" "$mb" &
  shop-load 127.0.0.1:80 "$((s + 3))" 4 >/dev/null &
  sleep 1
  "$@"
  wait; sleep 3
}
for f in reqlat fsync slowsql biolatency runqlat; do
  echo "######## bpftrace bt/$f.bt"
  incident sudo timeout -s INT "$s" bpftrace -q bt/$f.bt
done
echo "######## BCC 0.29 (Ubuntu's bpfcc-tools) on this kernel"
sudo biolatency-bpfcc 1 1 2>&1 | grep -E "error:|Exception"
sudo runqlat-bpfcc 1 1 2>&1 | grep -E "error:|Exception"
