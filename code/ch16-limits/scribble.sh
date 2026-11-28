#!/bin/sh
# Start a test process, let scribble write into its memory for 3 seconds,
# then show what the process printed and what the kernel logged.
set -e
cd "$(dirname "$0")"
T=$(realpath ../target/release/scribble-target)
out=$(mktemp)
$T 8 >"$out" &
sleep 2
sudo ../target/release/scribble $! "$T" 3
wait
cat "$out"; rm -f "$out"
echo "--- dmesg"
sudo dmesg | grep bpf_probe_write_user | tail -1
