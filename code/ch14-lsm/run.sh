#!/bin/sh
# Build warden and run the chapter's experiments in the order the chapter
# quotes them. Every policy is scoped to a cgroup we name; every loader
# runs under timeout.
set -e
cd "$(dirname "$0")"
./gen-offsets.sh
./build.sh
./setup-lab.sh
./shop-attack.sh
./shop-attack.sh policy-shop-strict.txt
./strict-restart.sh
./build-test.sh report
./build-test.sh block
./agent-test.sh report
./agent-test.sh block
./honey-test.sh
./cpu-check.sh
./cost.sh
./shop-cost.sh
