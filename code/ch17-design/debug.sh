#!/bin/sh
# What an operator sees of a running shopwatch with bpftool alone.
B=/usr/local/sbin/bpftool
pid=$(pgrep -x shopwatch)
echo "== programs held by shopwatch (pid $pid)"
sudo $B prog show | awk -v p="shopwatch($pid)" \
  '/^[0-9]+:/ {h = $1 " " $2 " " $4} index($0, p) {print h}'
echo "== links"
sudo $B link show | grep -E "^[0-9]+:" | grep -v -E "cgroup  prog|perf_event" |
  head -20
sudo $B link show | grep -c perf_event | sed 's/^/perf_event links: /'
echo "== one program"
sudo $B prog show name switch
echo "== the pinned COST table, one row, both CPUs"
sudo $B map lookup pinned /sys/fs/bpf/shopwatch/COST key 4 0 0 0
echo "== a scrape, some lines"
curl -s http://127.0.0.1:9187/metrics |
  grep -E 'endpoint="checkout"|sched_switch|le="4095"|comm="cat"|client_req|alerts'
