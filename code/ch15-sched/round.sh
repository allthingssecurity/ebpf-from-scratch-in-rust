#!/bin/sh
# One round of the noisy-neighbour experiment, four runs of shop-load:
#   quiet   no batch job
#   batch   batch job, every cgroup at the default CPUWeight (100)
#   weight  batch job, batch.slice at CPUWeight=1
#   idle    batch job run with the SCHED_IDLE policy
#   cgidle  batch job, batch.slice at CPUWeight=idle (cgroup cpu.idle=1)
#   scx     batch job, default weights, shopsched loaded
#   scx-nopre, scx-s3   the same without preemption / with 3 ms shop slices
# Usage: [REST=s] round.sh ROUND [SECONDS] [MODES...]   (inside the VM)
# REST: idle seconds before each run, so that the e2-medium's CPU burst
# budget can refill (section 15.10). cyclictest watches every run: a large
# wake-up delay for its SCHED_FIFO threads means the VM itself was paused.
cd "$(dirname "$0")"
R=${1:-1}; SECS=${2:-20}; shift 2 2>/dev/null
MODES=${*:-quiet batch weight scx}
CG=/sys/fs/cgroup/batch.slice
usage() { awk '/^usage_usec/ {print $2}' $CG/cpu.stat; }
steal() { awk '/^cpu / {print $9}' /proc/stat; }   # in 1/100 s
idle() { awk '/^cpu / {print $5}' /proc/stat; }
# CPU time of the other top-level slices, in ms, for the record.
slices() {
  for sl in shop payment system user; do
    awk -v s=$sl '/^usage_usec/ {printf "%s=%d ", s, $2 / 1000}' \
      /sys/fs/cgroup/$sl.slice/cpu.stat
  done
}

# How fast is the host right now? One cache-heavy stress-ng worker for 4 s,
# nothing else running (section 15.10: this number moves on its own).
probe() {
  taskset -c 0 stress-ng --cpu 1 --cpu-method "$1" -t 4 --metrics-brief 2>&1 |
    awk '/metrc/ && $4 == "cpu" {print $(NF-1)}'
}
echo "== round $R probe: matrixprod $(probe matrixprod) int64 $(probe int64)"
# TCP counters that would show lost packets, for the record.
NETC="TcpRetransSegs|TcpExtTCPTimeouts|TcpExtListenOverflows|TcpExtListenDrops"
NETC="$NETC|TcpExtTCPSynRetrans|TcpExtTCPLossProbes|TcpExtTCPDelivered"
netsnap() { nstat -az 2>/dev/null | grep -E "^($NETC) " | awk '{print $1, $2}' | sort; }
REST=${REST:-0}
for mode in $MODES; do
  sleep "$REST"
  sudo systemctl set-property --runtime batch.slice CPUWeight=100
  [ $mode = weight ] &&
    sudo systemctl set-property --runtime batch.slice CPUWeight=1
  [ $mode = idle ] && export BATCH_POLICY=idle
  # Through systemd: it resets cpu.idle written behind its back.
  [ $mode = cgidle ] &&
    sudo systemctl set-property --runtime batch.slice CPUWeight=idle
  [ $mode != quiet ] && ./batch.sh $((SECS + 15))
  unset BATCH_POLICY
  envs=
  case $mode in
    scx-nopre) opts=--no-preempt ;;
    scx-s3) opts="--shop-slice-ms 3" ;;
    # the first version: no kick, and the scx constants left at 0 (needs a
    # loader patched with why/no-enums.patch, section 15.9)
    scx-v1) opts=--no-preempt; envs=SHOPSCHED_NO_ENUMS=1 ;;
    *) opts= ;;
  esac
  if [ ${mode%%-*} = scx ]; then
    sudo env $envs ../target/release/shopsched $CG $opts \
      >/tmp/shopsched.out 2>&1 &
    until grep -q attached /tmp/shopsched.out; do sleep 0.1; done
  fi
  sleep 3
  netsnap >/tmp/net0
  u0=$(usage); s0=$(steal); i0=$(idle); c0=$(slices)
  sudo cyclictest -m -p 99 -t 2 -a -i 1000 -q -D "$SECS" >/tmp/ct.out 2>&1 &
  ct=$!
  shop-load 127.0.0.1:80 "$SECS" 4 >/tmp/load.out
  wait $ct
  u1=$(usage); s1=$(steal); i1=$(idle); c1=$(slices)
  netsnap >/tmp/net1
  if [ ${mode%%-*} = scx ]; then
    sudo pkill -INT -x shopsched; sleep 1
  fi
  ./batch.sh stop
  echo "== round $R mode $mode: batch got $(( (u1 - u0) / 10000 )) cs of CPU" \
       "in ${SECS} s, idle $((i1 - i0)) cs, steal $((s1 - s0)) cs," \
       "vm pause $(awk '/^T:/ {for (i = 1; i < NF; i++) if ($i == "Max:") printf "%s ", $(i+1)}' /tmp/ct.out) us"
  echo "tcp: $(join /tmp/net0 /tmp/net1 | awk '{printf "%s=%d ", $1, $3 - $2}')"
  echo "slices ms before: $c0"
  echo "slices ms after:  $c1"
  cat /tmp/load.out
  [ ${mode%%-*} = scx ] && cat /tmp/shopsched.out
  sleep 5
done
sudo systemctl set-property --runtime batch.slice CPUWeight=100
