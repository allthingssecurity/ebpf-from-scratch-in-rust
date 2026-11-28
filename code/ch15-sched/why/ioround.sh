#!/bin/sh
# One run of a round.sh mode with io.bt and offcpu.bt watching.
# Usage: ioround.sh MODE [TAG]
cd "$(dirname "$0")/.."
sudo timeout -s INT 70 bpftrace why/io.bt >/tmp/io.out 2>&1 & b=$!
sudo timeout -s INT 70 bpftrace why/offcpu.bt >/tmp/off.out 2>&1 & c=$!
sleep 4
./round.sh "${2:-io}" 20 "$1" | grep -E "==|tcp:|^products|^checkout|rescued|DEBUG wait"
sudo kill -INT $b $c 2>/dev/null; wait $b $c
grep -v -E "^Attaching|^@rq" /tmp/io.out
echo "--- off-CPU > 50 ms"
grep -v "^Attaching" /tmp/off.out
