#!/bin/sh
# (a) An "attacker" in the shop's cgroup subtree, first as the shop's user,
# then as root, under warden with the given policy.
# Usage: ./shop-attack.sh [POLICY]     (default policy-shop.txt)
set -e
cd "$(dirname "$0")"
POLICY=${1:-policy-shop.txt}
log=$(mktemp)
sudo timeout 60 ../target/release/warden "$POLICY" 12 >"$log" &
until grep -q watching "$log"; do sleep 0.1; done
for u in shop root; do
  echo "--- attacker as $u, in shop.slice"
  sudo systemd-run -q --wait --pipe --collect --slice=shop.slice --uid=$u \
    python3 /srv/ch14/attacker.py 2>&1 || true
done
echo "--- the shop itself: $(curl -s -o /dev/null -w '%{http_code}' \
  -X POST '127.0.0.1/cart?user=1&product=1') from /cart"
wait
echo "--- warden's log:"; cat "$log"; rm -f "$log"
