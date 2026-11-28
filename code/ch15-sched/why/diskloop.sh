#!/bin/sh
# Is the disk slow on its own when the shop is slow? Alternates, N times:
# 12 s of small synchronous writes with nothing else running, then 15 s of
# shop-load with the batch job under shopsched. disk.bt watches both.
cd "$(dirname "$0")/.."
N=${1:-10}
bt() { sudo timeout -s INT "$1" bpftrace why/disk.bt 2>/dev/null |
       awk '/^@n:/{n=$2} /^@over32ms:/{o=$2} /^@max_ms:/{m=$2}
            END {printf "reqs %s >32ms %s max %s ms", n, o+0, m}'; }
echo "time     | alone: dsync writes            | shopsched run"
for i in $(seq "$N"); do
  bt 13 >/tmp/d1 & b=$!; sleep 1
  dd if=/dev/zero of=/var/tmp/ddprobe bs=4k count=600 oflag=dsync 2>/dev/null
  wait $b; rm -f /var/tmp/ddprobe
  ./batch.sh 30
  sudo ../target/release/shopsched >/tmp/shopsched.out 2>&1 &
  until grep -q attached /tmp/shopsched.out; do sleep 0.1; done
  sleep 2
  bt 17 >/tmp/d2 & b=$!; sleep 1
  r=$(shop-load 127.0.0.1:80 15 4 | awk '/^products/ {print $3 " req/s, p99 " $5}')
  wait $b
  sudo pkill -INT -x shopsched; sleep 1; ./batch.sh stop
  resc=$(awk '/enqueued/ {print $8}' /tmp/shopsched.out | tr -d ,)
  echo "$(date +%H:%M:%S) | $(cat /tmp/d1) | $r, rescued $resc, $(cat /tmp/d2)"
  sleep 2
done
