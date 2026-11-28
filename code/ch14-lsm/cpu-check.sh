#!/bin/sh
# Does the LSM hook run on both CPUs? Read the honeytoken 5 times from
# CPU 0 and 5 times from CPU 1, and count warden's alerts.
set -e
cd "$(dirname "$0")"
log=$(mktemp)
sudo timeout 60 ../target/release/warden policy-honey.txt 4 >"$log" &
until grep -q watching "$log"; do sleep 0.1; done
for c in 0 1; do
  for i in 1 2 3 4 5; do taskset -c $c cat /srv/ch14/home/.aws/credentials >/dev/null; done
done
wait
echo "alerts: $(grep -c HONEYTOKEN "$log") for 10 reads"; rm -f "$log"
