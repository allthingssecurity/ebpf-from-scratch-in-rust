#!/bin/sh
# The shop under load, three runs without warden and three with the
# shop policy and the honeytoken loaded.
set -e
cd "$(dirname "$0")"
run() { shop-load 127.0.0.1:80 15 4 | grep -E 'endpoint|checkout|products'; }
echo "without warden:"; for i in 1 2 3; do run; done
cat policy-honey.txt policy-shop.txt >/tmp/ch14-policy-cost.txt
log=$(mktemp)
sudo timeout 300 ../target/release/warden /tmp/ch14-policy-cost.txt 200 >"$log" &
until grep -q watching "$log"; do sleep 0.1; done
echo "with warden:"; for i in 1 2 3; do run; done
sudo pkill -INT -f 'target/release/warden /tmp/ch14-policy-cost' || true
wait || true
echo "events logged: $(grep -c -E '^(DENY|WARN|ok)' "$log" || true)"; rm -f "$log"
