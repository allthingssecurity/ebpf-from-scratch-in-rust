#!/bin/sh
# Runs inside the lab VM: which hooks see 20 fdatasync() calls, made on
# CPU 0 and then on CPU 1? (The vfs_fsync_range one-liner saw nothing.)
f=$(mktemp)
loop="import os
fd = os.open('$f', os.O_WRONLY)
for i in range(20):
    os.write(fd, b'x'); os.fdatasync(fd)"
for cpu in 0 1; do
  sudo timeout 8 bpftrace -q -e '
    tracepoint:raw_syscalls:sys_enter /comm == "python3" && args->id == 75/
      { @raw_fdatasync = count(); }
    kprobe:__x64_sys_fdatasync /comm == "python3"/ { @kprobe_sys = count(); }
    kprobe:do_fsync /comm == "python3"/ { @do_fsync = count(); }
    kprobe:vfs_fsync /comm == "python3"/ { @vfs_fsync = count(); }
    kprobe:vfs_fsync_range /comm == "python3"/ { @vfs_fsync_range = count(); }
    kprobe:ext4_sync_file /comm == "python3"/ { @ext4_sync_file = count(); }
    kprobe:file_write_and_wait_range /comm == "python3"/ { @fwawr = count(); }' &
  sleep 5; taskset -c $cpu python3 -c "$loop"; wait
  echo "^ 20 fdatasync calls on CPU $cpu"
done
rm -f "$f"
echo "\$ sudo grep -w -E 'do_fsync|vfs_fsync|vfs_fsync_range|ext4_sync_file' /proc/kallsyms"
sudo grep -w -E 'do_fsync|vfs_fsync|vfs_fsync_range|ext4_sync_file' /proc/kallsyms | cut -c18-
