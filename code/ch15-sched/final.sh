#!/bin/sh
# The comparison of section 15.10: N rounds of the shop alone, the batch job
# with default weights, with CPUWeight=idle, and with shopsched, each run
# after REST idle seconds so the e2-medium's burst budget is not used up.
# Writes ~/ch15-final-R.txt. Usage: final.sh [N] [REST]
cd "$(dirname "$0")"
N=${1:-5}; export REST=${2:-60}
for r in $(seq "$N"); do
  ./round.sh "f$r" 20 quiet batch cgidle scx > ~/ch15-final-$r.txt 2>&1
done
