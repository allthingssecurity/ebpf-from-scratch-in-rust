#!/bin/sh
# Runs inside the lab VM: print the kernel features this book relies on.
echo "kernel: $(uname -r)"
echo "active LSMs: $(cat /sys/kernel/security/lsm)"
grep -E "^CONFIG_(BPF_SYSCALL|BPF_JIT|DEBUG_INFO_BTF|BPF_LSM|SCHED_CLASS_EXT|UPROBES|FPROBE|BPF_KPROBE_OVERRIDE|FUNCTION_ERROR_INJECTION|NET_CLS_BPF|NET_ACT_BPF)=" \
  "/boot/config-$(uname -r)"
echo "kernel.unprivileged_bpf_disabled = $(cat /proc/sys/kernel/unprivileged_bpf_disabled)"
echo "BTF for the kernel: $(ls -l /sys/kernel/btf/vmlinux | awk '{print $5}') bytes"
