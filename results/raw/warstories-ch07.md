# War stories, chapter 7

## 1. fentry can't attach to `__x64_sys_getppid`

First version of the hook benchmark used getppid(2). kprobe on `__x64_sys_getppid` worked; fentry failed at load:

```
Error: unknown BTF type `__x64_sys_getppid`
```

`bpftool btf dump file /sys/kernel/btf/vmlinux` on ebpf1 has `FUNC '__x64_sys_write'` but no `__x64_sys_getppid`
(only the static `__do_sys_getppid`, which kallsyms doesn't list, so it is inlined). `/proc/kallsyms` does list
`T __x64_sys_getppid`, which is why the kprobe could attach. fentry targets are named by BTF id, so a function that
exists in kallsyms but not in BTF can be kprobed but not fentry'd. The benchmark moved to write(2) to /dev/null,
whose `__x64_sys_write` is in BTF, so every hook kind attaches to the same function.

## 2. The getppid tracepoint fires on CPU 1, the write tracepoint doesn't

First run (getppid, before the move to write): `syscalls/sys_enter_getppid` counted 1,000,000 of 1,000,000 calls
pinned to CPU 1. `syscalls/sys_enter_write` (cpu-check.sh) counts zero on CPU 1. getppid's trace event has no
user-memory field (`print fmt: ""`); write's has `__data_loc char[] __buf_val`, a copy of the user buffer. That
matches research/facts.md section 5: only syscall tracepoints whose event reads user memory are hit by the CPU-0
bug.

## 3. ndrec deadlocked on its first run

The first ndrec started the test with `Command::pre_exec` blocking on a socket until the parent had put the child's
pid in the TARGET map. Every run hung: `ps` showed the parent and a child still called `ndrec` (it never reached
exec), both sleeping. Cause: `std::process::Command::spawn` does not return until the child has exec'd (it waits on
a close-on-exec pipe to report exec errors), and the child was waiting for the parent. Fix: filter by command name
(the kernel sets `comm` at exec), inserted before the spawn.

## 4. A system call costs 1.7 microseconds on this VM

Baseline `getppid` and `write` loops took about 1,700 ns per call on ebpf1 (e2-medium), several times what the
same loop takes on bare metal. `/sys/devices/system/cpu/vulnerabilities` shows why: `meltdown: Mitigation: PTI`,
`retbleed: Mitigation: IBRS`, `mds: Mitigation: Clear CPU buffers`: every kernel entry and exit switches page
tables and flushes buffers. CPU: `Intel(R) Xeon(R) CPU @ 2.20GHz` under KVM.
