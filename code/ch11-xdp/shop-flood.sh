#!/bin/sh
# The shop under attack: shop-load against nginx on 127.0.0.1:80 while
# client1 floods ebpf1's internal address, with and without a defence.
# Usage: ./shop-flood.sh [SECONDS] [CASE...]
#   CASE: quiet udp syn udp+iptables udp+xdp syn+xdp
cd "$(dirname "$0")"
SECS=${1:-20}; shift 2>/dev/null
[ $# -gt 0 ] || set -- quiet udp syn udp+iptables udp+xdp syn+xdp
. "$(dirname "$0")/addrs.sh"
FLOODS=~/code/ch11-xdp
for case in "$@"; do
  echo "== $case"
  case $case in
    *+iptables)
      sudo iptables -t raw -I PREROUTING -s $CLIENT -j DROP
      sudo iptables -t raw -I PREROUTING -s $CLIENT -p tcp --sport 22 -j ACCEPT ;;
    *+xdp)
      sudo timeout $((SECS + 30)) ../target/release/xdpdrop ens4 skb \
        $((SECS + 8)) $CLIENT/32 >/tmp/xdpdrop.log 2>&1 &
      sleep 2 ;;
  esac
  case $case in
    udp*) ssh client1 "sudo $FLOODS/flood-udp.sh $ME $((SECS + 6))" \
            >/tmp/flood.log 2>&1 & ;;
    syn*) ssh client1 "sudo $FLOODS/flood-syn.sh $ME $((SECS + 6))" \
            >/tmp/flood.log 2>&1 & ;;
  esac
  sleep 3
  shop-load 127.0.0.1:80 "$SECS" 4
  wait
  case $case in
    *+iptables)
      sudo iptables -t raw -D PREROUTING -s $CLIENT -j DROP
      sudo iptables -t raw -D PREROUTING -s $CLIENT -p tcp --sport 22 -j ACCEPT ;;
  esac
  [ "$case" = quiet ] || sed 's/^/  flood: /' /tmp/flood.log | tail -2
done
