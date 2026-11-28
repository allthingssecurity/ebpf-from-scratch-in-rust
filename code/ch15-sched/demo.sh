#!/bin/sh
# Load shopsched, look at it from sysfs and bpftool, unload it with
# Ctrl-C (SIGINT) and look again. Inside the VM.
cd "$(dirname "$0")"
show() {
  echo "state: $(cat /sys/kernel/sched_ext/state)" \
       "ops: $(cat /sys/kernel/sched_ext/root/ops 2>/dev/null || echo -)" \
       "enable_seq: $(cat /sys/kernel/sched_ext/enable_seq)"
}
echo "--- before"; show
sudo ../target/release/shopsched >/tmp/shopsched.out 2>&1 &
until grep -q attached /tmp/shopsched.out; do sleep 0.1; done
echo "--- loaded"; show
grep -E "^ *ext\.|^policy" /proc/self/sched
sudo /usr/local/sbin/bpftool prog list | grep -A1 struct_ops
sudo /usr/local/sbin/bpftool map list | grep -A1 struct_ops
./batch.sh 3; sleep 3
echo "--- Ctrl-C"
sudo pkill -INT -x shopsched; sleep 1
cat /tmp/shopsched.out
echo "--- after"; show
grep -E "^ *ext\.|^policy" /proc/self/sched
sudo dmesg | grep sched_ext | tail -4
