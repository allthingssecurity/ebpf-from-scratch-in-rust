#!/bin/sh
# Count requests per client address, block a range, and show that the
# pinned tables outlive the loader.
cd "$(dirname "$0")"
B=/usr/local/sbin/bpftool
IPC=../target/release/ipcount
sudo rm -rf /sys/fs/bpf/shop

start() {   # run ipcount in the background until it says it is counting
  out=$(mktemp)
  sudo $IPC "$@" >"$out" 2>&1 &
  until grep -q counting "$out"; do sleep 0.1; done
}

echo "### first run: block 127.0.0.64/26"
start 12 127.0.0.64/26
./clients.sh 127.0.0 10 14 3 0
./clients.sh 127.0.0 20 24 3 1
./clients.sh 127.0.0 70 71 1 1
wait; cat "$out"

echo "### after the loader exited"
sudo ls -l /sys/fs/bpf/shop
sudo $B prog show name front_in || echo "(no program front_in)"
sudo $B map show pinned /sys/fs/bpf/shop/CLIENTS
sudo $B map show pinned /sys/fs/bpf/shop/BLOCKLIST
sudo $B map dump pinned /sys/fs/bpf/shop/BLOCKLIST
# One more range, 127.0.0.32/28, written with bpftool while no loader runs:
# key = prefix length (u32, little endian) then the address (network order).
sudo $B map update pinned /sys/fs/bpf/shop/BLOCKLIST \
  key hex 1c 00 00 00 7f 00 00 20 value hex 01
sudo $B map dump pinned /sys/fs/bpf/shop/BLOCKLIST
sudo $B map lookup pinned /sys/fs/bpf/shop/CLIENTS key 127 0 0 10

echo "### second run: same tables"
start 8
./clients.sh 127.0.0 10 10 1 1
./clients.sh 127.0.0 35 35 1 0
wait; cat "$out"

echo "### remove the pins"
sudo rm -r /sys/fs/bpf/shop
sudo $B map show | grep -E "CLIENTS|BLOCKLIST" || echo "(maps gone)"
