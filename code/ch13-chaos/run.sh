#!/bin/sh
# Build the chapter's tools and run its experiments in the order the
# chapter quotes them. Takes about ten minutes; leaves the shop in its
# default (unsafe) checkout mode.
set -e
cd "$(dirname "$0")"
./build.sh
./errlist.sh
./strace-commit.sh
./cpu-check.sh
./fsync-test.sh 0 20                       # baseline
./fsync-test.sh 20 20                      # 2% of syncs fail (crashes the shop)
sudo systemctl reset-failed shop-backend; sudo systemctl start shop-backend
./safe-mode.sh on
./fsync-test.sh 20 20                      # the fixed checkout
./fsync-test.sh 200 20                     # 20%: pending orders
./safe-mode.sh off
./delay-test.sh to 300 20                  # 300 ms on requests to :9090
./delay-test.sh to 300 10 nofq             # the same without fq
./one-checkout.sh
./delay-test.sh from 2500 20               # late replies, original checkout
./safe-mode.sh on
./delay-test.sh from 2500 20               # late replies, fixed checkout
./reconcile.sh
./safe-mode.sh off
./ioslow.sh 20 20                          # a slow disk without eBPF
