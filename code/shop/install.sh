#!/bin/sh
# Runs inside the lab VM: build and start the shop behind nginx.
# Usage: code/shop/install.sh
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
export DEBIAN_FRONTEND=noninteractive
sudo apt-get install -y -qq nginx libsqlite3-dev sqlite3 >/dev/null 2>&1
cargo build -q --release
sudo install -m 755 ../target/release/shop-backend ../target/release/shop-payment \
  ../target/release/shop-load /usr/local/bin/
id shop >/dev/null 2>&1 || sudo useradd --system --home /var/lib/shop shop
sudo install -d -o shop -g shop /var/lib/shop
if [ ! -f /etc/shop/tls/shop.crt ]; then
  sudo install -d /etc/shop/tls
  sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=shop.local" \
    -keyout /etc/shop/tls/shop.key -out /etc/shop/tls/shop.crt 2>/dev/null
fi
sudo install -m 644 deploy/nginx-shop.conf /etc/nginx/sites-available/shop
sudo ln -sf /etc/nginx/sites-available/shop /etc/nginx/sites-enabled/shop
sudo rm -f /etc/nginx/sites-enabled/default
sudo install -m 644 deploy/shop-backend.service deploy/shop-payment.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable -q --now shop-payment shop-backend
sudo systemctl restart shop-payment shop-backend nginx
sleep 1
curl -s http://127.0.0.1/health; echo
curl -sk https://127.0.0.1/products | cut -c1-120; echo
