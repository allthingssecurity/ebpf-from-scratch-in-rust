#!/bin/sh
# Runs inside the lab VM: what eBPF is already loaded before we load anything.
B=/usr/local/sbin/bpftool
echo "\$ bpftool prog list   # as a normal user"
$B prog list 2>&1 | head -3
echo "\$ sudo bpftool prog list | grep -c '^[0-9]'"
sudo $B prog list | grep -c '^[0-9]'
echo "\$ sudo bpftool prog list   (first two)"
sudo $B prog list | head -8
echo "\$ sudo bpftool prog list | awk '/^[0-9]/ {print \$2, \$4}' | sort | uniq -c"
sudo $B prog list | awk '/^[0-9]/ {print $2, $4}' | sort | uniq -c
echo "\$ sudo bpftool cgroup tree"
sudo $B cgroup tree
echo "\$ sudo bpftool map list | grep -c '^[0-9]'"
sudo $B map list | grep -c '^[0-9]'
for u in systemd-logind systemd-networkd systemd-udevd systemd-journald; do
  echo "\$ systemctl show -p IPAddressDeny -p DevicePolicy $u"
  systemctl show -p IPAddressDeny -p DevicePolicy $u
done
