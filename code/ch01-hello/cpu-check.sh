#!/bin/sh
# Which hooks see 20 execs run on CPU 0 and on CPU 1?  (war story 5)
loop='for i in $(seq 20); do /bin/true; done'
for cpu in 0 1; do
  sudo timeout 6 bpftrace -q -e '
    tracepoint:syscalls:sys_enter_execve /comm == "bash"/ { @sys_enter_execve = count(); }
    tracepoint:syscalls:sys_enter_openat /comm == "true"/ { @sys_enter_openat = count(); }
    tracepoint:raw_syscalls:sys_enter /comm == "bash" && args->id == 59/ { @raw_sys_enter_59 = count(); }
    tracepoint:sched:sched_process_exec /comm == "true"/ { @sched_process_exec = count(); }
    kprobe:__x64_sys_execve /comm == "bash"/ { @kprobe_sys_execve = count(); }' &
  sleep 4; taskset -c $cpu bash -c "$loop"; wait
  echo "^ bpftrace, loop on CPU $cpu"
  sudo perf stat -a -x, -e syscalls:sys_enter_execve -- \
    taskset -c $cpu bash -c "$loop" 2>&1 | cut -d, -f1,3
  echo "^ perf stat (no eBPF), loop on CPU $cpu"
done
uname -r
