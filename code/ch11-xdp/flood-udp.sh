#!/bin/sh
# Runs on client1: a UDP flood made by the kernel's own packet generator
# (pktgen), 64-byte frames to port 80 of DST from random source ports.
# Usage: sudo ./flood-udp.sh DST SECONDS [THREADS] [PPS]  (PPS 0 = flat out)
set -e
DST=${1:?usage: flood-udp.sh DST SECONDS [THREADS] [PPS]}
SECS=${2:-30}; THREADS=${3:-1}; PPS=${4:-0}
modprobe pktgen
PG=/proc/net/pktgen
# pktgen writes Ethernet frames itself, so it needs the next hop's MAC:
# in Google's network every packet goes to the gateway.
GW=$(ip route show default | awk '{print $3}')
ping -c1 -W1 "$GW" >/dev/null 2>&1 || true
MAC=$(ip neigh show "$GW" | awk '{print $5}')
echo reset > $PG/pgctrl
t=0
while [ $t -lt "$THREADS" ]; do
  dev=ens4@$t
  echo "add_device $dev" > $PG/kpktgend_$t
  # Bursts of 8 are faster, but with a rate set pktgen then sent far more
  # than the rate (cost.sh's first run), so with a rate: one at a time.
  burst=8; [ "$PPS" -gt 0 ] && burst=1
  for cmd in "count 0" "pkt_size 64" "delay 0" "burst $burst" "dst $DST" \
      "dst_mac $MAC" "udp_dst_min 80" "udp_dst_max 80" \
      "udp_src_min 1024" "udp_src_max 65000" "flag UDPSRC_RND"; do
    echo "$cmd" > $PG/$dev
  done
  [ "$PPS" -gt 0 ] && echo "ratep $((PPS / THREADS))" > $PG/$dev
  t=$((t + 1))
done
echo start > $PG/pgctrl &
sleep "$SECS"
echo stop > $PG/pgctrl
wait
t=0
while [ $t -lt "$THREADS" ]; do
  grep -A1 "Result" $PG/ens4@$t | tr -s ' ' | tail -2
  t=$((t + 1))
done
