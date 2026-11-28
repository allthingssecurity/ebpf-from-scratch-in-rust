#!/bin/sh
# Everything chapter 11 quotes, in order. Runs on ebpf1 and needs client1,
# made ready from the laptop with code/lab/client-vm.sh.
set -e
cd "$(dirname "$0")"
./build.sh
./attach-test.sh
./virtio-features.sh
./measure-all.sh 20
./cost.sh 200000 15
for round in 1 2 3; do ./shop-flood.sh 20; done
