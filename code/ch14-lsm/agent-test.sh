#!/bin/sh
# (c) The stand-in agent in its own cgroup, under warden.
# Usage: ./agent-test.sh report|block
set -e
cd "$(dirname "$0")"
MODE=${1:?usage: agent-test.sh report|block}
# A fresh workspace: a tiny Python module and its test.
rm -rf /srv/ch14/agent-ws/* /srv/ch14/agent-ws/.tmp
mkdir -p /srv/ch14/agent-ws/.tmp
printf 'import unittest, calc\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(calc.add(2, 3), 5)\n' \
  >/srv/ch14/agent-ws/test_calc.py
python3 agent/api-standin.py & api=$!
sed "s/MODE/$MODE/" policy-agent.txt >/tmp/ch14-policy-agent.txt
log=$(mktemp)
sudo timeout 120 ../target/release/warden /tmp/ch14-policy-agent.txt 60 >"$log" &
until grep -q watching "$log"; do sleep 0.1; done
sudo systemd-run -q --scope --slice=ch14-agent.slice --uid="$(id -u)" \
  --gid="$(id -g)" env HOME=/srv/ch14/home TMPDIR=/srv/ch14/agent-ws/.tmp \
  PATH=/usr/bin:/bin bash agent/agent.sh 2>&1
sleep 1
sudo pkill -INT -f 'target/release/warden /tmp/ch14-policy-agent' || true
kill $api; wait || true
echo "--- warden's log:"; cat "$log"; rm -f "$log"
