#!/bin/sh
# What dropping a flood costs, at a fixed rate the VM can keep up with:
# how much CPU is left for ordinary programs while CONF drops PPS packets
# per second. A busy loop on each CPU counts how far it gets in SECONDS;
# "quiet" (no flood) is 100 %.
# Usage: ./cost.sh [PPS] [SECONDS]
cd "$(dirname "$0")"
PPS=${1:-400000}; SECS=${2:-15}; . "$(dirname "$0")/addrs.sh"
spin() {  # iterations of an empty loop on CPU $1 in SECS seconds
  taskset -c "$1" python3 -c "import time
end, n = time.monotonic() + $SECS, 0
while time.monotonic() < end: n += 1
print(n)"
}
rule() {
  sudo iptables -t "$2" "$1" "$3" -s $CLIENT -j DROP
  sudo iptables -t "$2" "$1" "$3" -s $CLIENT -p tcp --sport 22 -j ACCEPT
}
one() {
  conf=$1
  case $conf in
    iptables-input) rule -I filter INPUT ;;
    iptables-raw) rule -I raw PREROUTING ;;
    xdp-skb) sudo timeout $((SECS + 40)) ../target/release/xdpdrop ens4 skb \
               $((SECS + 14)) $CLIENT/32 >/tmp/xdpdrop.log 2>&1 &
             sleep 2 ;;
  esac
  [ "$conf" = quiet ] || ssh client1 \
    "sudo ~/code/ch11-xdp/flood-udp.sh $ME $((SECS + 8)) 1 $PPS" \
    >/tmp/flood.log 2>&1 &
  sleep 4
  rx0=$(cat /sys/class/net/ens4/statistics/rx_packets)
  spin 0 >/tmp/spin0 & p0=$!
  spin 1 >/tmp/spin1 & p1=$!
  wait $p0 $p1
  rx1=$(cat /sys/class/net/ens4/statistics/rx_packets)
  wait
  case $conf in
    iptables-input) rule -D filter INPUT ;;
    iptables-raw) rule -D raw PREROUTING ;;
  esac
  echo "$conf $(( (rx1 - rx0) / SECS )) $(cat /tmp/spin0) $(cat /tmp/spin1)"
}
for round in 1 2 3; do
  for conf in quiet none iptables-input iptables-raw xdp-skb; do
    one $conf
  done
done | awk -v pps="$PPS" '
  $1 == "quiet" { q0 = $3; q1 = $4 }
  { printf "%-15s offered %4d kpps  rx %4d kpps  CPU left: cpu0 %3.0f%%  " \
           "cpu1 %3.0f%%\n", $1, ($1 == "quiet" ? 0 : pps / 1000), $2 / 1000,
           100 * $3 / q0, 100 * $4 / q1; fflush() }'
