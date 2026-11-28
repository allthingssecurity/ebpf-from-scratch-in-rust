#!/bin/sh
# One measurement: client1 floods ebpf1 with UDP for SECONDS while CONF
# drops the flood. Prints the offered rate, the rate the NIC delivered and
# the rate CONF dropped, averaged over the whole flood.
# All counters are read before and after the flood, never during it: while
# the flood runs, user space on ebpf1 hardly gets the CPU at all
# (results/raw/warstories-ch11.md, story 5).
# Usage: ./measure.sh none|iptables-input|iptables-raw|xdp-skb [SECONDS]
cd "$(dirname "$0")"
CONF=${1:?usage: measure.sh CONF [SECONDS]}; SECS=${2:-20}
. "$(dirname "$0")/addrs.sh"

rule() {  # rule -I|-D TABLE CHAIN: drop client1, except its SSH packets
  sudo iptables -t "$2" "$1" "$3" -s $CLIENT -j DROP
  sudo iptables -t "$2" "$1" "$3" -s $CLIENT -p tcp --sport 22 -j ACCEPT
}
dropped() {  # packets the configuration has dropped so far
  case $CONF in
    none) awk '/^Udp:/ {n++} /^Udp:/ && n == 2 {print $3 + $4}' /proc/net/snmp ;;
    iptables-input) sudo iptables -L INPUT -v -x -n | awk '/DROP/ {print $1}' ;;
    iptables-raw) sudo iptables -t raw -L PREROUTING -v -x -n |
                    awk '/DROP/ {print $1}' ;;
    xdp-skb) awk '$1 ~ /^[0-9]+$/ {d += $3} END {print d + 0}' /tmp/xdpdrop.log ;;
  esac
}
rx() { cat /sys/class/net/ens4/statistics/rx_packets; }

case $CONF in
  iptables-input) rule -I filter INPUT ;;
  iptables-raw) rule -I raw PREROUTING ;;
  xdp-skb) sudo timeout $((SECS + 60)) ../target/release/xdpdrop ens4 skb \
             $((SECS + 20)) $CLIENT/32 >/tmp/xdpdrop.log 2>&1 &
           sleep 3 ;;
esac
rx0=$(rx); d0=$(dropped)
ssh client1 "sudo ~/code/ch11-xdp/flood-udp.sh $ME $SECS" >/tmp/flood.log 2>&1
sleep 2
rx1=$(rx)
[ "$CONF" = xdp-skb ] && wait  # the loader prints its last counts and exits
d1=$(dropped)
case $CONF in
  iptables-input) rule -D filter INPUT ;;
  iptables-raw) rule -D raw PREROUTING ;;
esac
# pktgen's own report: "Result: OK: <usec>(...) usec, <packets> (64byte..."
set -- $(grep -o "OK: [0-9]*\|usec, [0-9]*" /tmp/flood.log | tr -dc '0-9\n')
awk -v c="$CONF" -v us="$1" -v sent="$2" -v rx=$((rx1 - rx0)) \
    -v d=$((d1 - d0)) 'BEGIN {
  s = us / 1e6
  printf "%-15s offered %5.0f  delivered %5.0f  dropped %5.0f kpps" \
         "  (%.0f%% of delivered)\n", c, sent / s / 1e3, rx / s / 1e3,
         d / s / 1e3, 100 * d / rx }'
