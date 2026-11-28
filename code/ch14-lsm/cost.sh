#!/bin/sh
# What warden costs a process it doesn't watch: open()+close() of one file
# in a loop on CPU 1, five runs without warden and five with it loaded.
set -e
cd "$(dirname "$0")"
bench() {
  taskset -c 1 python3 -c '
import os, time
N = 300000
t = time.perf_counter()
for _ in range(N):
    os.close(os.open("/etc/os-release", os.O_RDONLY))
print(f"{(time.perf_counter() - t) / N * 1e9:.0f} ns per open+close")'
}
echo "without warden:"; for i in 1 2 3 4 5; do bench; done
cat policy-honey.txt policy-shop.txt >/tmp/ch14-policy-cost.txt
log=$(mktemp)
sudo timeout 300 ../target/release/warden /tmp/ch14-policy-cost.txt 200 >"$log" &
until grep -q watching "$log"; do sleep 0.1; done
echo "with warden (honeytoken + shop policy):"; for i in 1 2 3 4 5; do bench; done
sudo pkill -INT -f 'target/release/warden /tmp/ch14-policy-cost' || true
wait || true; rm -f "$log"
echo "without warden again:"; for i in 1 2 3 4 5; do bench; done
