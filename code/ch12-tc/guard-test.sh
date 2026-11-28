#!/bin/sh
# Try allowed and forbidden traffic from inside the shop's cgroup, first
# without egressguard, then with it, on each CPU; then run the shop.
# Usage: ./guard-test.sh
cd "$(dirname "$0")"
CG=/sys/fs/cgroup/shop.slice
run() {  # run CPU WHAT CMD...: CMD as user shop, in a new unit in shop.slice
  cpu=$1 what=$2; shift 2
  printf "$ %s\n" "$what"
  sudo systemd-run --quiet --wait --pipe --collect --slice=shop.slice \
    -p User=shop taskset -c "$cpu" "$@" 2>&1
  echo "(exit $?)"
}
CURL="curl -sS -m 5 -o /dev/null -w %{http_code}\n"
tests() {
  run "$1" "curl -d amount=1 http://127.0.0.1:9090/pay" \
    $CURL -d amount=1 http://127.0.0.1:9090/pay
  run "$1" "curl http://1.1.1.1/" $CURL http://1.1.1.1/
  run "$1" "curl http://example.com/" $CURL http://example.com/
  run "$1" "ping -c 1 -W 2 1.1.1.1" ping -c 1 -W 2 1.1.1.1
  # UDP with sendto() and no connect(): only the packet hook sees this.
  run "$1" "python3: sendto(b'hello', ('1.1.1.1', 53))" python3 -c "import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
print(s.sendto(b'hello', ('1.1.1.1', 53)), 'bytes sent')"
}
echo "== without egressguard"
tests 0
sudo timeout 120 ../target/release/egressguard $CG 70 \
  127.0.0.1:9090 serve:8080 >/tmp/guard.log 2>&1 &
sleep 2
grep -q attached /tmp/guard.log || { cat /tmp/guard.log; exit 1; }
for cpu in 0 1; do
  echo "== with egressguard, CPU $cpu"
  tests $cpu
done
echo "== the shop, with egressguard"
shop-load 127.0.0.1:80 10 4
wait
echo "== egressguard's log"
cat /tmp/guard.log
