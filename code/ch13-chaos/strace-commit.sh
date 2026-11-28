#!/bin/sh
# Which sync calls does one SQLite commit make? strace the backend while
# one item goes into a cart.
PID=$(systemctl show -p MainPID --value shop-backend)
sudo timeout 3 strace -f -p "$PID" -e trace=fsync,fdatasync,openat,unlink \
  -o /tmp/ch13-strace.txt &
sleep 1
curl -s -X POST '127.0.0.1:8080/cart?user=99&product=1'; echo
wait
sed -E 's/^[0-9]+ +//' /tmp/ch13-strace.txt | grep -v -E 'resumed|detached'
