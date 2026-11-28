#!/bin/sh
# Chapters 11 and 12: create the second machine (the flood source and remote
# client), install what it needs, and let the lab VM reach it over SSH, so
# the chapters' scripts on the lab VM can run `ssh client1 ...`.
# Usage: ./client-vm.sh [CLIENT] [SERVER]      (default: client1 ebpf1)
# Delete it afterwards with ./down.sh client1 (it is an e2-medium).
set -e
cd "$(dirname "$0")"
. ./env.sh
C=${1:-client1}; S=${2:-ebpf1}
gcloud compute instances describe "$C" --project="$PROJECT" --zone="$ZONE" \
  >/dev/null 2>&1 || ./free-vm.sh "$C" e2-medium
./wait.sh "$C"
./on.sh "$C" 'sudo apt-get update -qq; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq hping3 >/dev/null 2>&1; sudo install -d /opt/lab; hping3 --version | head -1'
# The flood scripts live in chapter 11's folder; client1 runs them as root.
./push.sh "$C" ch11-xdp
# A key for the lab VM, authorized on the client. Google's internal DNS
# resolves VM names, so "client1" works as a host name inside the network.
./on.sh "$S" 'test -f ~/.ssh/id_ed25519 || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519; cat ~/.ssh/id_ed25519.pub' |
  tail -1 > /tmp/lab-vm.pub
KEY=$(cat /tmp/lab-vm.pub); rm -f /tmp/lab-vm.pub
./on.sh "$C" "mkdir -p ~/.ssh && grep -qF '$KEY' ~/.ssh/authorized_keys 2>/dev/null || echo '$KEY' >> ~/.ssh/authorized_keys"
./on.sh "$S" "ssh -o StrictHostKeyChecking=accept-new $C hostname"
