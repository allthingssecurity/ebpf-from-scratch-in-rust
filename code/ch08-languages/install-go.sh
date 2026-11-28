#!/bin/sh
# Install Go 1.27.4 (released 2026-11-10) from go.dev into /usr/local/go,
# checking the tarball against the checksum go.dev publishes.
set -e
V=go1.27.4
SUM=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
[ -x /usr/local/go/bin/go ] && /usr/local/go/bin/go version | grep -q "$V " && exit 0
cd /tmp
curl -sSLO https://go.dev/dl/$V.linux-amd64.tar.gz
echo "$SUM  $V.linux-amd64.tar.gz" | sha256sum -c
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf $V.linux-amd64.tar.gz
rm $V.linux-amd64.tar.gz
/usr/local/go/bin/go version
