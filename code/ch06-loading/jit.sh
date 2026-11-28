#!/bin/sh
# One program as the verifier left it (xlated) and as the JIT compiled it.
cd "$(dirname "$0")"
B=/usr/local/sbin/bpftool
for which in rust c; do
  sudo ../target/release/corefield $which 6 &
  sleep 3
  for name in tgid_70 tgid_68 tgid_core; do
    id=$(sudo $B prog show name $name 2>/dev/null | head -1 | cut -d: -f1)
    [ -n "$id" ] || continue
    echo "### $name"
    sudo $B prog show id $id
    echo "--- xlated"; sudo $B prog dump xlated id $id
    echo "--- jited";  sudo $B prog dump jited id $id
  done
  wait
done
