#!/bin/sh
# What stands between an attacker and bpf() on this VM, and what is
# loaded right now. Run inside the VM as a normal user (it uses sudo).
BPFTOOL=/usr/local/sbin/bpftool
echo "== sysctl"
sysctl kernel.unprivileged_bpf_disabled kernel.bpf_stats_enabled
echo "== lockdown"
cat /sys/kernel/security/lockdown
echo "== active LSMs"
cat /sys/kernel/security/lsm; echo
echo "== kernel config"
grep -E "CONFIG_(SECURITY_LOCKDOWN|LOCK_DOWN|BPF_UNPRIV|BPF_JIT_ALW|BPF_LSM)" \
  /boot/config-"$(uname -r)"
echo "== secure boot"
mokutil --sb-state 2>&1
echo "== a normal user asks for the program list"
$BPFTOOL prog list 2>&1 | head -2
echo "== programs (root)"
sudo $BPFTOOL prog list
echo "== maps (root)"
sudo $BPFTOOL map list
echo "== links (root)"
sudo $BPFTOOL link list
