#!/bin/sh
# Which XDP modes does this VM's NIC accept? Attaches xdpdrop with an empty
# blocklist (it drops nothing) for a few seconds in each mode, shows what
# the kernel reports while attached, and checks it is gone afterwards.
cd "$(dirname "$0")"
BIN=../target/release/xdpdrop
# Print our own SSH client's public address as "ssh-client".
ME=${SSH_CLIENT%% *}
echo "== NIC driver"; ethtool -i ens4 | head -2
echo "== kernel $(uname -r)"
for mode in native skb; do
  echo "== mode $mode"
  sudo dmesg -C
  sudo timeout 20 $BIN ens4 $mode 4 >/tmp/xdp.out 2>&1 &
  sleep 2
  ip -d link show ens4 | grep -o "prog/xdp[a-z]* id [0-9]*" || echo "(no xdp on ens4)"
  [ -x /usr/local/sbin/bpftool ] && sudo /usr/local/sbin/bpftool net show dev ens4 | grep -A1 xdp
  wait
  sed "s/$ME/ssh-client/" /tmp/xdp.out
  sudo dmesg | grep -i -E "xdp|virtio|ens4" | sed 's/^\[[ 0-9.]*\] //'
  echo "-- after exit:"
  ip -d link show ens4 | grep -o "prog/xdp[a-z]* id [0-9]*" || echo "(no xdp on ens4)"
done
