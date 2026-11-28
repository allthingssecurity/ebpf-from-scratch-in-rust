#!/bin/sh
# How busy do 4, 8 and 16 customers make the shop?
cd "$(dirname "$0")"; . ./lib.sh
for c in 4 8 16; do
  echo "== $c customers"
  shop_cpu "$c"
  sleep 2
done
