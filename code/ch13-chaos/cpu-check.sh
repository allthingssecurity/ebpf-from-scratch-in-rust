#!/bin/sh
# Does fsyncfail see calls on both CPUs, and only in its cgroup?
# A transient service runs 200 fdatasync calls on CPU 0, then on CPU 1;
# the same loop also runs outside that cgroup, where nothing may fail.
set -e
cd "$(dirname "$0")"
F=../target/release/fsyncfail
sudo systemd-run -q --collect --unit=ch13-victim -p WorkingDirectory=$PWD \
  sh -c 'sleep 2; for c in 0 1; do
         python3 fdatasync-loop.py 200 $c /tmp/ch13-victim.dat; done' 
CG=/sys/fs/cgroup/system.slice/ch13-victim.service
until [ -d $CG ]; do sleep 0.1; done
sudo timeout 30 $F $CG 500 6 &
sleep 1
python3 fdatasync-loop.py 200 1 /tmp/ch13-outside.dat
wait
echo "--- the victim's own output:"
sudo journalctl -q -u ch13-victim --since "-1min" -o cat | grep cpu
rm -f /tmp/ch13-outside.dat; sudo rm -f /tmp/ch13-victim.dat
