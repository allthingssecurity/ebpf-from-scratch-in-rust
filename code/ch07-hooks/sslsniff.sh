#!/bin/sh
# Start sslsniff, make one HTTPS request to nginx, and print what it saw.
# Then capture the same request on the wire to show it is encrypted there.
cd "$(dirname "$0")"
B=../target/release
out=$(mktemp)
sudo $B/sslsniff 4 >"$out" &
until grep -q tracing "$out"; do sleep 0.1; done
curl -sk https://127.0.0.1/products -o /dev/null
wait
cat "$out"
echo "--- the same request as tcpdump sees it on port 443"
sudo timeout 3 tcpdump -i lo -s0 -w /tmp/tls.pcap port 443 2>/dev/null &
sleep 1; curl -sk https://127.0.0.1/products -o /dev/null; wait
echo "packets: $(tcpdump -r /tmp/tls.pcap 2>/dev/null | wc -l)," \
  "containing GET: $(tcpdump -r /tmp/tls.pcap -A 2>/dev/null | grep -c GET)"
rm -f "$out"
