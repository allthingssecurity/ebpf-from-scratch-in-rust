#!/bin/sh
# The other half of the fix: ask the payment provider which orders it
# charged, and mark those pending rows paid. (A real provider has an API
# for this; ours prints its ledger at /count.)
ids=$(curl -s --max-time 5 127.0.0.1:9090/count | sed -n 2p | tr ' ' ,)
[ -n "$ids" ] || { echo "no charges with an order id"; exit 0; }
sudo sqlite3 /var/lib/shop/shop.db "
  SELECT 'pending before: ' || count(*) FROM orders WHERE paid = 0;
  UPDATE orders SET paid = 1 WHERE paid = 0 AND id IN ($ids);
  SELECT 'marked paid:    ' || changes();
  SELECT 'pending after:  ' || count(*) FROM orders WHERE paid = 0;"
