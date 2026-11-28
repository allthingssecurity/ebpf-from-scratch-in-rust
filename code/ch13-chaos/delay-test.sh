#!/bin/sh
# Delay the payment API's packets with paydelay while customers shop.
# Usage: ./delay-test.sh to|from DELAY_MS [SECONDS] [nofq]
#   to:   requests to 127.0.0.1:9090 wait;  from: its replies wait
#   nofq: leave lo without the fq qdisc, to see what happens then
set -e
cd "$(dirname "$0")"
DIR=${1:?usage: delay-test.sh to|from DELAY_MS [SECONDS] [nofq]}
MS=${2:?}; SECS=${3:-20}
probe() {   # one charge, timed by curl (counts in the ledger, so: first)
  curl -s -o /dev/null --max-time 10 -w "  one payment call: %{time_total} s\n" \
    -d amount=1 127.0.0.1:9090/pay
}
if [ "$4" != nofq ]; then
  sudo tc qdisc replace dev lo root fq
fi
echo "qdisc on lo: $(tc qdisc show dev lo | head -1)"
log=$(mktemp)
sudo timeout $((SECS + 40)) ../target/release/paydelay lo "$DIR" 9090 "$MS" \
  $((SECS + 8)) >"$log" &
until grep -q delaying "$log"; do sleep 0.1; done
cat "$log"
probe
curl -s --max-time 5 127.0.0.1:9090/count >"$log.ledger"
o0=$(sudo sqlite3 /var/lib/shop/shop.db "SELECT count(*) FROM orders")
shop-load 127.0.0.1:80 "$SECS" 4
sleep 4   # replies still held in fq reach the payment ledger and the shop
o1=$(sudo sqlite3 /var/lib/shop/shop.db "SELECT count(*) FROM orders")
./check-ledger.sh "$log.ledger"
echo "order rows written:            $((o1 - o0))"
wait
tail -n 1 "$log"; rm -f "$log" "$log.ledger"
sudo tc qdisc del dev lo root 2>/dev/null || true
echo "qdisc on lo after: $(tc qdisc show dev lo | head -1)"
