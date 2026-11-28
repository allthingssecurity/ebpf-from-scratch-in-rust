#!/bin/sh
# The nightly batch job: two CPU-bound workers (one per vCPU) in
# batch.slice, for N seconds. Usage: batch.sh SECONDS | batch.sh stop
# BATCH_POLICY=idle runs it with the SCHED_IDLE policy.
if [ "$1" = stop ]; then
  sudo systemctl stop nightly-batch 2>/dev/null; exit 0
fi
sudo systemd-run --quiet --slice=batch.slice --unit=nightly-batch \
  -p CPUSchedulingPolicy="${BATCH_POLICY:-other}" \
  stress-ng --cpu 2 --timeout "${1:-60}s"
