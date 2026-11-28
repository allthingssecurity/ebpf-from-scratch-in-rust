#!/bin/sh
# Second-by-second counters during a flood, to see where packets go.
# Usage: ./timeline.sh none|iptables-input|iptables-raw [SECONDS]
cd "$(dirname "$0")"
if [ "$(chrt -p $$ | grep -c FIFO)" = 0 ]; then
  exec sudo chrt -f 50 runuser -u "$(id -un)" -- "$0" "$@"
fi
CONF=${1:-none}; SECS=${2:-20}; . "$(dirname "$0")/addrs.sh"
rule() {
  sudo iptables -t "$2" "$1" "$3" -s $CLIENT -j DROP
  sudo iptables -t "$2" "$1" "$3" -s $CLIENT -p tcp --sport 22 -j ACCEPT
}
case $CONF in
  iptables-input) rule -I filter INPUT ;;
  iptables-raw) rule -I raw PREROUTING ;;
esac
ssh client1 "sudo ~/code/ch11-xdp/flood-udp.sh $ME $SECS" >/tmp/flood.log 2>&1 &
nstat -n
softnet() {  # packets processed and dropped by the per-CPU receive queues
  python3 -c 'r = [l.split() for l in open("/proc/net/softnet_stat")]
print(sum(int(x[0], 16) for x in r), sum(int(x[1], 16) for x in r))'
}
printf "%3s %7s %7s %7s %7s %7s %7s %5s %5s\n" t rx ipin noect noport \
  sn_proc sn_drop busy0 busy1
prev_rx=$(cat /sys/class/net/ens4/statistics/rx_packets)
prev_sn=$(softnet)
prev_cpu=$(grep -E '^cpu[01] ' /proc/stat | cut -d' ' -f2-9 | tr '\n' ' ')
for t in $(seq 1 $((SECS + 4))); do
  sleep 1
  rx=$(cat /sys/class/net/ens4/statistics/rx_packets)
  sn=$(softnet)
  cpu=$(grep -E '^cpu[01] ' /proc/stat | cut -d' ' -f2-9 | tr '\n' ' ')
  ns=$(nstat 2>/dev/null)
  get() { echo "$ns" | awk -v k="$1" '$1 == k {print $2}'; }
  python3 - "$t" "$prev_rx" "$rx" "$(get IpInReceives)" "$(get IpExtInNoECTPkts)" \
    "$(get UdpNoPorts)" $prev_sn $sn $prev_cpu $cpu <<'PY'
import sys
a = sys.argv[1:]
t, rx0, rx1 = a[0], int(a[1]), int(a[2])
ipin, noect, noport = (int(x or 0) for x in a[3:6])
p0, d0, p1, d1 = map(int, a[6:10])
c = list(map(int, a[10:]))
c0, c1 = c[:16], c[16:]
def busy(x, y):
    d = [b - a for a, b in zip(x, y)]
    return 100 * (sum(d) - d[3] - d[4]) / max(sum(d), 1)
print(f"{t:>3} {(rx1-rx0)//1000:>6}k {ipin//1000:>6}k {noect//1000:>6}k "
      f"{noport//1000:>6}k {(p1-p0)//1000:>6}k {(d1-d0)//1000:>6}k "
      f"{busy(c0[:8], c1[:8]):4.0f}% {busy(c0[8:], c1[8:]):4.0f}%")
PY
  prev_rx=$rx; prev_sn=$sn; prev_cpu=$cpu
done
wait
case $CONF in
  iptables-input) sudo iptables -L INPUT -v -x -n | grep DROP; rule -D filter INPUT ;;
  iptables-raw) sudo iptables -t raw -L PREROUTING -v -x -n | grep DROP
                rule -D raw PREROUTING ;;
esac
cat /tmp/flood.log
