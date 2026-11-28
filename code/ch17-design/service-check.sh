#!/bin/sh
# Is the installed service working, as whom, with which capabilities?
cd "$(dirname "$0")"; . ./lib.sh
pid=$(pgrep -x shopwatch)
ps -o user,pid,rss,cmd -p "$pid"
grep CapEff /proc/"$pid"/status
capsh --decode="$(awk '/CapEff/ {print $2}' /proc/"$pid"/status)"
sudo ls -l /sys/fs/bpf/shopwatch
shop-load 127.0.0.1:80 5 2 >/dev/null
cat /srv/shopwatch/.aws/credentials >/dev/null
scrape | grep -E 'requests_total|alerts|execs_total\{comm="cat"|fsync_us_count'
journalctl -u shopwatch --no-pager -n 5 -o cat
