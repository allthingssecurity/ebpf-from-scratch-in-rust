#!/bin/sh
# shopsched --stall never runs the batch queue. The batch job starves, and
# the kernel's watchdog should eject the scheduler after timeout_ms (5 s).
cd "$(dirname "$0")"
./batch.sh 30
sleep 1
start=$(date +%s.%N)
sudo ../target/release/shopsched --stall
end=$(date +%s.%N)
echo "shopsched ran for $(echo "$end - $start" | bc) s"
echo "state: $(cat /sys/kernel/sched_ext/state)"
./batch.sh stop
echo "--- dmesg"
sudo dmesg | grep -A12 "sched_ext: BPF scheduler \"shopsched\"" | tail -16
