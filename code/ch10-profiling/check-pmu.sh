#!/bin/sh
# Does this VM have hardware performance counters?
echo '$ ls /sys/bus/event_source/devices/'
ls /sys/bus/event_source/devices/
echo '$ sudo perf stat -e cycles,instructions,cpu-clock -- sleep 1'
sudo perf stat -e cycles,instructions,cpu-clock -- sleep 1 2>&1 | grep -E "cycles|instructions|cpu-clock"
echo '$ sudo dmesg | grep -i -E "performance events|pmu"'
sudo dmesg | grep -i -E "performance events|pmu"
