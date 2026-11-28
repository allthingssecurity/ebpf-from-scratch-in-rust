#!/bin/sh
# Type information for two kernels: the one we run (7.0, from
# /sys/kernel/btf/vmlinux) and Ubuntu 24.04's original 6.8 kernel, taken
# from its package without installing it. Writes btf/ and prints where
# task_struct's tgid field sits in each.
set -e
cd "$(dirname "$0")"
BPFTOOL=/usr/local/sbin/bpftool
mkdir -p btf && cd btf
if [ ! -f vmlinux-6.8 ]; then
  apt-get download -q linux-image-unsigned-6.8.0-31-generic >/dev/null
  dpkg-deb --fsys-tarfile linux-image-unsigned-6.8.0-31-generic_*.deb |
    tar -xf - ./boot/vmlinuz-6.8.0-31-generic
  /usr/src/linux-headers-$(uname -r)/scripts/extract-vmlinux \
    boot/vmlinuz-6.8.0-31-generic > vmlinux-6.8
  rm -rf boot ./*.deb
fi
rm -f vmlinux-7.0.btf; cp /sys/kernel/btf/vmlinux vmlinux-7.0.btf
$BPFTOOL btf dump file vmlinux-6.8 format c > vmlinux-6.8.h
$BPFTOOL btf dump file vmlinux-7.0.btf format c > vmlinux-7.0.h
for f in vmlinux-6.8 vmlinux-7.0.btf; do
  echo "== $f"
  $BPFTOOL btf dump file $f | grep -A 1500 "STRUCT 'task_struct' size" |
    grep -m1 -E "STRUCT 'task_struct'"
  $BPFTOOL btf dump file $f | grep -A 1500 "STRUCT 'task_struct' size" |
    grep -m3 -E "'(pid|tgid|comm)' type_id"
done
