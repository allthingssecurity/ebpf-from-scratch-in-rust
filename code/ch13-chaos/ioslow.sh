#!/bin/sh
# The nearest thing to a slow disk without eBPF: cap the backend's write
# operations per second with the cgroup io controller (io.max), run the
# load generator, then remove the cap.
# Usage: ./ioslow.sh WRITE_IOPS [SECONDS]
set -e
IOPS=${1:?usage: ioslow.sh WRITE_IOPS [SECONDS]}; SECS=${2:-20}
CG=/sys/fs/cgroup/shop.slice/shop-backend.service
DEV=$(findmnt -n -o SOURCE -T /var/lib/shop | sed 's/[0-9]*$//')
sudo systemctl set-property --runtime shop-backend.service \
  "IOWriteIOPSMax=$DEV $IOPS"
echo "io.max: $(cat $CG/io.max)"
shop-load 127.0.0.1:80 "$SECS" 4
sudo systemctl set-property --runtime shop-backend.service IOWriteIOPSMax=
echo "io.max after: $(cat $CG/io.max 2>/dev/null || echo none)"
