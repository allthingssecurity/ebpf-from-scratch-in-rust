#!/bin/sh
# One checkout with 300 ms on packets to the payment API, under tcpdump:
# where do the milliseconds go?
cd "$(dirname "$0")"
sudo tc qdisc replace dev lo root fq
sudo timeout 20 ../target/release/paydelay lo to 9090 300 8 >/dev/null &
sleep 1
sudo timeout 6 tcpdump -i lo -n -ttt 'tcp port 9090' 2>/dev/null >/tmp/ch13-dump.txt &
sleep 1
curl -s -X POST '127.0.0.1:8080/cart?user=77&product=5' >/dev/null
curl -s -o /dev/null -w "checkout: %{http_code} in %{time_total} s\n" \
  -X POST '127.0.0.1:8080/checkout?user=77'
wait
sudo tc qdisc del dev lo root
sed -E 's/127\.0\.0\.1\.//g; s/, options \[[^]]*\]//' /tmp/ch13-dump.txt
