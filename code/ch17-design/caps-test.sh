#!/bin/sh
# Run shopwatch as the shopwatch user with a given set of capabilities, to
# find what each attach needs. Usage: ./caps-test.sh [+cap,+cap...]
cd "$(dirname "$0")"
caps=${1:-+bpf,+perfmon,+net_admin,+dac_read_search}
sudo rm -rf /sys/fs/bpf/shopwatch-test
sudo install -d -o shopwatch -m 700 /sys/fs/bpf/shopwatch-test
sed 's|/sys/fs/bpf/shopwatch$|/sys/fs/bpf/shopwatch-test|; s|9187|9188|' \
  shopwatch.conf >/tmp/shopwatch-test.conf
echo "--- with $caps"
sudo timeout 3 setpriv --reuid=shopwatch --regid=shopwatch --clear-groups \
  --inh-caps=-all,$caps --ambient-caps=-all,$caps \
  /usr/local/bin/shopwatch /tmp/shopwatch-test.conf 2>&1 | head -6
sudo rm -rf /sys/fs/bpf/shopwatch-test
