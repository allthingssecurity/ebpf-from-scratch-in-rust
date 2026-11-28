#!/bin/sh
# (d) Three readers of the honeytoken: this login session, a systemd job,
# and an orphan whose parent exited before it read.
set -e
cd "$(dirname "$0")"
T=/srv/ch14/home/.aws/credentials
log=$(mktemp)
sudo timeout 60 ../target/release/warden policy-honey.txt 8 >"$log" &
until grep -q watching "$log"; do sleep 0.1; done
cat $T >/dev/null
sudo systemd-run -q --wait --collect --unit=nightly-deploy \
  sh -c "grep -c aws_ $T >/dev/null"
sh -c "(sleep 1; head -c1 $T >/dev/null) &"
wait || true
echo "--- warden's log:"; cat "$log"; rm -f "$log"
