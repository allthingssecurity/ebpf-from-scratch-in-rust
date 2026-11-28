#!/bin/sh
# Where does clock_gettime go? Count calls by the flaky test (5 runs) with a
# uprobe on the kernel's vDSO image on disk and one on libc's wrapper.
cd "$(dirname "$0")"
B=$PWD/../target/release
VDSO=/lib/modules/$(uname -r)/vdso/vdso64.so
echo "--- the vDSO in a process's memory map"
grep vdso /proc/self/maps
echo "--- symbols the vDSO exports"
nm -D $VDSO | grep clock_gettime
sudo timeout 8 bpftrace -q -e "
  BEGIN { @vdso_file = 0; @libc_clock_gettime = 0; @clock_gettime_syscall = 0; }
  uprobe:$VDSO:__vdso_clock_gettime /comm == \"flaky\"/ { @vdso_file++; }
  uprobe:/lib/x86_64-linux-gnu/libc.so.6:clock_gettime /comm == \"flaky\"/
    { @libc_clock_gettime++; }
  tracepoint:raw_syscalls:sys_enter /comm == \"flaky\" && args->id == 228/
    { @clock_gettime_syscall++; }
  END { printf(\"after 5 runs of flaky:\n\"); }" &
sleep 4
for i in 1 2 3 4 5; do $B/flaky >/dev/null; done
wait
