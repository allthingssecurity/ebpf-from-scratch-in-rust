#!/bin/sh
# An upgrade under load. shop-load runs for 30 s; at 10 s the agent is
# stopped and started again (the same binary stands in for a new version).
# The pinned maps carry the counts across; requests served while no agent
# is attached are not counted.
cd "$(dirname "$0")"; . ./lib.sh
d=$(mktemp -d); start_agent $d/a1
scrape >$d/s0
shop-load 127.0.0.1:80 30 4 >$d/load &
load=$!
sleep 10
t0=$(date +%s%N); stop_agent; t1=$(date +%s%N)
echo "== agent stopped; still pinned:"
sudo ls /sys/fs/bpf/shopwatch
sudo /usr/local/sbin/bpftool map show pinned /sys/fs/bpf/shopwatch/COST
sudo /usr/local/sbin/bpftool prog show name handle_enter ||
  echo "(no program handle_enter)"
t2=$(date +%s%N); start_agent $d/a2; t3=$(date +%s%N)
echo "== new agent: $(head -1 $d/a2)"
ms() { echo $(( ($2 - $1) / 1000000 )); }
echo "stop $(ms $t0 $t1) ms, looking $(ms $t1 $t2) ms," \
  "start $(ms $t2 $t3) ms: blind for $(ms $t0 $t3) ms"
wait $load  # not the agent, which runs on in the background
scrape >$d/s1
echo "== requests: counted across the upgrade vs served (shop-load)"
python3 reqs.py $d/s0 $d/s1 $d/load
stop_agent; rm -rf $d
