#!/bin/sh
# Why does /products take 40 ms through nginx and 0.5 ms without it?
# One request, watched by bpftrace (sends) and tcpdump (segments and ACKs).
cd "$(dirname "$0")"
sudo timeout 5 bpftrace -q bt/sends.bt &
sudo timeout 5 tcpdump -i lo -nn -ttt 'tcp port 8080 and (tcp[tcpflags] & tcp-push != 0 or len > 52)' 2>/dev/null >/tmp/gap.pcap.txt &
sleep 2
for i in 1 2 3 4 5; do curl -s -o /dev/null -w "curl: %{time_total} s\n" http://127.0.0.1/products; done
wait
cat /tmp/gap.pcap.txt
