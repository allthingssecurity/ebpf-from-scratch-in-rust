#!/bin/sh
# Three rounds of measure.sh over every configuration, interleaved, so a
# slow minute on the shared host hits all of them alike.
# Usage: ./measure-all.sh [SECONDS]
cd "$(dirname "$0")"
for round in 1 2 3; do
  for conf in none iptables-input iptables-raw xdp-skb; do
    ./measure.sh $conf "${1:-20}"
  done
done
