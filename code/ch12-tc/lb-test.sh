#!/bin/sh
# Two shop backends behind tclb. client1 runs shop-load against the
# service port; after 10 seconds one backend is stopped.
# Usage: ./lb-test.sh on|off   (health checks in the loader on or off)
cd "$(dirname "$0")"
. ../ch11-xdp/addrs.sh; SVC=8000; SECS=25
HEALTH=; [ "$1" = off ] && HEALTH=--no-health
ssh client1 test -x /opt/lab/shop-load ||
  { scp -q /usr/local/bin/shop-load client1:/tmp/ &&
    ssh client1 sudo install -m 755 /tmp/shop-load /opt/lab/; }
for p in 8081 8082; do
  sudo systemd-run --quiet --collect --unit=shop-lb$p --slice=lb.slice \
    -p User=shop -E SHOP_LISTEN=$ME:$p -E SHOP_DB=/var/lib/shop/lb$p.db \
    /usr/local/bin/shop-backend
done
sleep 2
sudo timeout 90 ../target/release/tclb ens4 $ME $SVC $((SECS + 4)) \
  $HEALTH 8081 8082 >/tmp/lb.log 2>&1 &
sleep 2
ssh client1 "/opt/lab/shop-load $ME:$SVC $SECS 4" >/tmp/lb-load.log 2>&1 &
sleep 10
echo "stopping backend 8082 at second 10 of the load"
sudo systemctl stop shop-lb8082
wait
cat /tmp/lb.log /tmp/lb-load.log
sudo systemctl stop shop-lb8081
