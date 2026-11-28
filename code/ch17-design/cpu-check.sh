#!/bin/sh
# Does every hook run on both CPUs? Pin the shop (backend, nginx, payment)
# and a small workload to one CPU at a time, and read each hook's runs per
# CPU from the agent's own HITS table.
cd "$(dirname "$0")"; . ./lib.sh
./honeytoken.sh
d=$(mktemp -d); start_agent $d/agent
for cpu in 0 1; do
  pin_all $cpu
  scrape >$d/b
  taskset -c $cpu shop-load 127.0.0.1:80 5 2 >/dev/null
  taskset -c $cpu sh -c 'for i in 1 2 3 4 5 6 7 8 9 10; do /bin/true; done
    cat /srv/shopwatch/.aws/credentials >/dev/null'
  scrape >$d/a
  echo "== shop, load and test commands pinned to CPU $cpu"
  python3 hits.py $d/b $d/a
done
pin_all 0,1
stop_agent; grep ALERT $d/agent; rm -rf $d
