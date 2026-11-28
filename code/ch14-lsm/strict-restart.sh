#!/bin/sh
# Under the strict policy (exec only shop-backend), can systemd still
# restart the backend?
set -e
cd "$(dirname "$0")"
log=$(mktemp)
sudo timeout 60 ../target/release/warden policy-shop-strict.txt 8 >"$log" &
until grep -q watching "$log"; do sleep 0.1; done
sudo systemctl restart shop-backend; sleep 1
echo "after restart: $(systemctl is-active shop-backend)," \
     "health $(curl -s 127.0.0.1:8080/health)"
wait; cat "$log"; rm -f "$log"
