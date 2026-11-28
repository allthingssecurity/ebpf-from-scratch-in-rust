#!/bin/sh
# Swap the running shop-backend for one built with frame pointers (on), or
# back to the normal build (off). The frame-pointer build goes to its own
# target folder, so the book's shared one is left alone.
# Usage: ./fp-shop.sh on|off
set -e
cd "$(dirname "$0")/../shop"
. ~/.cargo/env
if [ "$1" = on ]; then
  RUSTFLAGS="-C force-frame-pointers=yes" CARGO_TARGET_DIR=../target-fp \
    cargo build -q --release --bin shop-backend
  bin=../target-fp/release/shop-backend
else
  cargo build -q --release --bin shop-backend
  bin=../target/release/shop-backend
fi
sudo install -m 755 "$bin" /usr/local/bin/shop-backend
sudo systemctl restart shop-backend
sleep 1
echo "shop-backend: frame pointers $1"
