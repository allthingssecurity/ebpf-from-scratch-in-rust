#!/bin/sh
# One shop-load run with the batch job and shopsched, while profile.bt and
# longrun.bt sample shop-backend. Usage: profile.sh [SECONDS]
cd "$(dirname "$0")/.."
SECS=${1:-20}
./batch.sh $((SECS + 15))
sudo ../target/release/shopsched >/tmp/shopsched.out 2>&1 &
until grep -q attached /tmp/shopsched.out; do sleep 0.1; done
sleep 3
sudo timeout -s INT $((SECS + 1)) bpftrace why/longrun.bt >/tmp/long.out 2>&1 &
b1=$!
sudo timeout -s INT $((SECS + 1)) bpftrace why/profile.bt >/tmp/prof.out 2>&1 &
b2=$!
sleep 2
shop-load 127.0.0.1:80 "$SECS" 4 | grep -E "products|checkout"
wait $b1 $b2
sudo pkill -INT -x shopsched; sleep 1
./batch.sh stop
grep -E "enqueued|DEBUG dispatch" /tmp/shopsched.out
echo "--- long runs"; tail -60 /tmp/long.out
echo "--- profile (top)"; grep "^@total" /tmp/prof.out; tail -80 /tmp/prof.out
