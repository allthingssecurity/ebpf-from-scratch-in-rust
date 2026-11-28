#!/bin/sh
# Mark the backend's traffic to the payment API with DSCP 46 (EF) on lo
# egress, and show the TOS byte in tcpdump before and with the program.
cd "$(dirname "$0")"
look() {  # three packets to the payment port, verbose IP header
  sudo timeout 15 tcpdump -i lo -c 3 -nv tcp dst port 9090 2>/dev/null |
    grep -o "tos 0x[0-9a-f]*" | sort | uniq -c &
  pid=$!
  sleep 1
  curl -s -o /dev/null -X POST "http://127.0.0.1/checkout?user=1"
  wait $pid  # not plain wait: that would also wait for dscpmark
}
echo "== without dscpmark"; look
sudo timeout 60 ../target/release/dscpmark lo 20 9090=46 >/tmp/dscp.log 2>&1 &
sleep 2
echo "== with dscpmark"; look
shop-load 127.0.0.1:80 10 4
wait
cat /tmp/dscp.log
