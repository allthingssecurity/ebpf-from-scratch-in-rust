#!/bin/sh
# Start bpfaudit, load programs from both CPUs with two different loaders
# (bpftrace, and scribble from section 16.3), then see what root can do
# to the audit.
cd "$(dirname "$0")"
BPFTOOL=/usr/local/sbin/bpftool
out=$(mktemp)
T=$(realpath ../target/release/scribble-target)
$T 20 >/dev/null & tpid=$!
sudo ../target/release/bpfaudit 30 >"$out" 2>&1 & apid=$!
until grep -q watching "$out"; do
  sleep 0.1
  kill -0 $apid 2>/dev/null || { tail -5 "$out"; kill $tpid; exit 1; }
done
for cpu in 0 1; do
  echo "--- bpftrace on CPU $cpu"
  sudo taskset -c $cpu bpftrace -e 'BEGIN { exit(); }' >/dev/null
  echo "--- scribble on CPU $cpu"
  sudo taskset -c $cpu ../target/release/scribble $tpid "$T" 1 >/dev/null
done
prog=$(sudo $BPFTOOL prog show name bpf_prog_load | awk -F: 'NR==1 {print $1}')
link=$(sudo $BPFTOOL link list |
  awk -F: -v p="$prog" '$2 ~ ("prog " p "( |$)") {print $1; exit}')
echo "--- our program is id $prog, its link is id $link"
sudo $BPFTOOL link show id "$link"
echo "--- root tries to detach the link"
sudo $BPFTOOL link detach id "$link"
echo "--- root kills the loader"
sudo pkill -9 -x bpfaudit
sleep 0.5
echo "--- bpftrace on CPU 0 again"
sudo taskset -c 0 bpftrace -e 'BEGIN { exit(); }' >/dev/null
sudo $BPFTOOL prog show name bpf_prog_load || echo "(no such program now)"
echo "--- bpfaudit's log"
cat "$out"; rm -f "$out"
kill $tpid 2>/dev/null
