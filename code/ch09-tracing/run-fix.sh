#!/bin/sh
# The backup job again, but in its own cgroup with its writes capped at
# MBPS MB/s (cgroup v2 io.max, set by systemd).  Usage: ./run-fix.sh [MBPS]
cd "$(dirname "$0")"
bps=${1:-10}
dev=$(findmnt -n -o SOURCE / | sed 's/[0-9]*$//')
echo "== shop-load, 4 customers, 20 s, backup job capped at $bps MB/s on $dev"
sudo systemd-run --quiet --scope -p "IOWriteBandwidthMax=$dev ${bps}M" \
  ./backup-job.sh 22 16 &
sleep 2
shop-load 127.0.0.1:80 20 4
wait
