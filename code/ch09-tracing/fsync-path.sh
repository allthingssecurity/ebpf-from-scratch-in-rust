#!/bin/sh
# Count calls into the fsync path for 5 s of load plus the backup job, and
# show what the kernel's symbol table and BTF say about vfs_fsync_range.
cd "$(dirname "$0")"
sudo timeout 8 bpftrace -q bt/fsync-path.bt &
sleep 2
./backup-job.sh 5 16 &
shop-load 127.0.0.1:80 5 4 >/dev/null
wait
sudo grep -w -E "vfs_fsync_range|vfs_fsync|do_fsync|ext4_sync_file" /proc/kallsyms
ls /usr/sbin/*.bt 2>/dev/null | head; apt-cache policy libbpf-tools 2>/dev/null | head -3
