#!/bin/sh
# Everything chapter 12 quotes, in order. Runs on ebpf1; lb-test.sh needs
# client1 (see ../ch11-xdp/run.sh) and the shop with SHOP_LISTEN support.
set -e
cd "$(dirname "$0")"
./build.sh
./guard-test.sh
./dscp-test.sh
for round in 1 2 3; do ./lb-test.sh on; ./lb-test.sh off; done
