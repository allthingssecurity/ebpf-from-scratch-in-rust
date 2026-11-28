#!/bin/sh
# Start shopwatch, put 5 s of load on the shop, print the metrics, stop.
cd "$(dirname "$0")"; . ./lib.sh
./honeytoken.sh
d=$(mktemp -d); start_agent $d/agent; cat $d/agent
shop-load 127.0.0.1:80 5 2
cat /srv/shopwatch/.aws/credentials >/dev/null
sleep 0.3
scrape
stop_agent; cat $d/agent; rm -rf $d
