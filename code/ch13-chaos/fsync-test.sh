#!/bin/sh
# Run the load generator while fsyncfail breaks the backend's disk syncs,
# then compare the payment provider's charges with the orders saved.
# Usage: ./fsync-test.sh PER_1000 [SECONDS]     (PER_1000=0: no faults)
set -e
cd "$(dirname "$0")"
RATE=${1:?usage: fsync-test.sh PER_1000 [SECONDS]}; SECS=${2:-30}
# The slice, not the service: a crashed service comes back in a new cgroup.
CG=/sys/fs/cgroup/shop.slice
DB=/var/lib/shop/shop.db
charges() { curl -s --max-time 5 127.0.0.1:9090/count | head -1; }
orders() { sudo sqlite3 $DB "SELECT count(*), coalesce(sum(paid),0) FROM orders"; }

c0=$(charges); o0=$(orders); t0=$(date +%s)
r0=$(systemctl show -p NRestarts --value shop-backend)
log=$(mktemp)
curl -s --max-time 5 127.0.0.1:9090/count >"$log.ledger"
sudo timeout $((SECS + 30)) ../target/release/fsyncfail $CG "$RATE" \
  $((SECS + 2)) >"$log" &
until grep -q failing "$log"; do sleep 0.1; done
cat "$log"
shop-load 127.0.0.1:80 "$SECS" 4
wait
tail -n 2 "$log"; rm -f "$log"
c1=$(charges); o1=$(orders)
n0=${o0%|*}; n1=${o1%|*}; p0=${o0#*|}; p1=${o1#*|}
echo "charges approved by the payment API:  $((c1 - c0))"
echo "order rows written:                   $((n1 - n0))"
echo "  of them marked paid:                $((p1 - p0))"
echo "charged, no paid order:               $((c1 - c0 - (p1 - p0)))"
./check-ledger.sh "$log.ledger"; rm -f "$log.ledger"
echo "backend restarts: $(( $(systemctl show -p NRestarts --value shop-backend) - r0 )),"\
     "panics logged: $(sudo journalctl -q -u shop-backend --since @$t0 | grep -c panicked || true)"
echo "backend: $(systemctl is-active shop-backend)," \
     "health: $(curl -s --max-time 2 127.0.0.1:8080/health || echo none)"
