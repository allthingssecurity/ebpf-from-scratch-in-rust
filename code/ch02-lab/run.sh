#!/bin/sh
# Runs inside the lab VM: everything chapter 2 shows, saved to out/.
# Usage: run.sh            (about four minutes)
#        run.sh builds     only the cold-build timing (several minutes)
cd "$(dirname "$0")"
mkdir -p out
if [ "$1" = builds ]; then
  ./build-times.sh >>out/ch02-build-times.txt 2>&1
  exit
fi
./versions.sh >out/ch02-versions.txt 2>&1
sh ../lab/features.sh >out/ch02-kernel-features.txt 2>&1
./fresh-look.sh >out/ch02-fresh-look.txt 2>&1
{ echo '$ code/shop/install.sh'; ../shop/install.sh; } >out/ch02-shop-install.txt 2>&1
{ systemctl status --no-pager -n0 shop-backend shop-payment nginx | grep -E "●|Active|CGroup"
  echo '$ systemctl show -p ControlGroup shop-backend'
  systemctl show -p ControlGroup shop-backend; } >out/ch02-shop-status.txt 2>&1
for i in 1 2 3; do
  echo "\$ shop-load 127.0.0.1:80 30 4    # run $i"
  shop-load 127.0.0.1:80 30 4
done >out/ch02-shop-load.txt 2>&1
./oneliners.sh >out/ch02-oneliners.txt 2>&1
./caps.sh >out/ch02-caps.txt 2>&1
