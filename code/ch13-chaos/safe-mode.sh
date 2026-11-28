#!/bin/sh
# Turn the shop's fixed checkout on or off (SHOP_CHECKOUT=safe), with a
# runtime drop-in: it is gone at the next reboot, and nothing else changes.
# Usage: ./safe-mode.sh on|off
set -e
D=/run/systemd/system/shop-backend.service.d
case "$1" in
  on)  sudo mkdir -p $D
       printf '[Service]\nEnvironment=SHOP_CHECKOUT=safe\n' |
         sudo tee $D/ch13-safe.conf >/dev/null ;;
  off) sudo rm -f $D/ch13-safe.conf ;;
  *)   echo "usage: safe-mode.sh on|off"; exit 1 ;;
esac
sudo systemctl daemon-reload
sudo systemctl reset-failed shop-backend 2>/dev/null || true
sudo systemctl restart shop-backend
sleep 1
sudo journalctl -q -u shop-backend -n 1 -o cat
