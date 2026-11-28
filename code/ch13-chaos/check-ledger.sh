#!/bin/sh
# Match the payment API's ledger against the orders table.
# Usage: ./check-ledger.sh BEFORE_FILE  (BEFORE_FILE: saved /count output)
DB=/var/lib/shop/shop.db
now=$(mktemp)
curl -s --max-time 5 127.0.0.1:9090/count >"$now"
c0=$(head -1 "$1"); c1=$(head -1 "$now")
sed -n 2p "$1" | tr ' ' '\n' | grep . | sort >"$now.ids0"
sed -n 2p "$now" | tr ' ' '\n' | grep . | sort >"$now.ids1"
ids=$(comm -13 "$now.ids0" "$now.ids1" | paste -sd, -)
echo "charges approved:              $((c1 - c0))"
echo "  of them with an order id:    $(echo "$ids" | tr , '\n' | grep -c .)"
if [ -n "$ids" ]; then
  sudo sqlite3 $DB "SELECT 'order rows for them, paid:    ' || count(*) FROM orders
    WHERE id IN ($ids) AND paid = 1;
    SELECT 'order rows for them, pending: ' || count(*) FROM orders
    WHERE id IN ($ids) AND paid = 0;"
fi
rm -f "$now" "$now.ids0" "$now.ids1"
