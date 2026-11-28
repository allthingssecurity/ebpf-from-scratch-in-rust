#!/bin/sh
# What shopwatch costs the shop: 3 rounds of shop-load (20 s, 4 customers)
# without and with the agent, then one run with the kernel's run-time
# statistics on, to see which of its programs the time goes to.
cd "$(dirname "$0")"; . ./lib.sh
d=$(mktemp -d)
rps() {
  awk '$1 ~ /^(products|search|cart|checkout)$/ {s += $3}
       $1 == "checkout" {p = $5}
       END {printf "%.1f req/s, checkout p99 %s ms", s, p}'
}
for r in 1 2 3; do
  echo "round $r none: $(shop-load 127.0.0.1:80 20 4 | rps)"
  start_agent $d/agent
  echo "round $r shopwatch: $(shop-load 127.0.0.1:80 20 4 | rps)"
  stop_agent
done
start_agent $d/agent
sudo sysctl -q kernel.bpf_stats_enabled=1
echo "with bpf_stats: $(shop-load 127.0.0.1:80 20 4 | rps)"
sudo /usr/local/sbin/bpftool -j prog show >$d/progs
sudo sysctl -q kernel.bpf_stats_enabled=0
python3 progstats.py $d/progs 20
stop_agent; rm -rf $d
