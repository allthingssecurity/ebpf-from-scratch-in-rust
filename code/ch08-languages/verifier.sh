#!/bin/sh
# What did the verifier make of each version's program? Loads each tool, then
# asks bpftool about the program it loaded: instructions after verification
# (xlated), native code size (jited) and instructions the verifier walked.
# Run as root: sudo ./verifier.sh
cd "$(dirname "$0")"
. ./tools.sh
BPFTOOL=/usr/local/sbin/bpftool
echo "$TOOLS" | while IFS=: read -r name cmd; do
  $cmd 6 >/dev/null 2>&1 & sleep 4
  id=$($BPFTOOL prog show | awk '/tracepoint/ && /handle_exec|sched_process/ {
         sub(":", "", $1); print $1}' | tail -1)
  echo "--- $name"
  $BPFTOOL prog show id "$id" | grep -E "xlated|verified" | sed 's/^ *//'
  $BPFTOOL prog dump xlated id "$id" | grep -c "^ *[0-9]*:" |
    sed 's/^/instructions: /'
  wait
done
echo "--- aya, first 30 instructions"
../target/release/execsnoop 6 >/dev/null & sleep 2
$BPFTOOL prog dump xlated name handle_exec | head -30
wait
echo "--- c, all instructions"
c/execsnoop-c 6 >/dev/null & sleep 2
$BPFTOOL prog dump xlated name handle_exec
wait
echo "--- libbpf versions"
dpkg-query -W -f '${Package} ${Version}\n' libbpf1
grep -A1 'name = "libbpf-sys"' ../Cargo.lock libbpf-rs/Cargo.lock 2>/dev/null |
  grep version
echo "--- shared libraries the C version needs"
for l in libbpf.so.1 libelf.so.1 libz.so.1 libzstd.so.1; do
  stat -L -c "%n %s" /lib/x86_64-linux-gnu/$l
done
