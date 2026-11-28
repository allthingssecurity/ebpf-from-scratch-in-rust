#!/bin/sh
# Build and run the first program, starting a few commands while it counts.
set -e
cd "$(dirname "$0")"
make -s
sudo ./hello 3 & sleep 1
for i in 1 2 3; do ls >/dev/null; date >/dev/null; done
wait
