#!/bin/sh
# Install shopwatch as a systemd service running as its own user, with
# capabilities instead of root. Run ./build.sh first.
set -e
cd "$(dirname "$0")"
id shopwatch >/dev/null 2>&1 || sudo useradd --system --no-create-home shopwatch
sudo install -m 755 ../target/release/shopwatch /usr/local/bin/
sudo install -m 644 shopwatch.conf /etc/shopwatch.conf
sudo install -m 644 shopwatch.service /etc/systemd/system/
./honeytoken.sh
# Pins left by a test run as root are root's: the service could not open them.
[ "${KEEP_PINS:-}" ] || sudo rm -rf /sys/fs/bpf/shopwatch
sudo systemctl daemon-reload
sudo systemctl enable -q shopwatch
sudo systemctl restart shopwatch
sleep 2
systemctl status shopwatch --no-pager | head -12
