#!/bin/sh
# Every experiment the chapter quotes, outputs in out/.
# Usage: ./run-all.sh [A|B|C]
cd "$(dirname "$0")"
mkdir -p out
./build.sh || exit 1
if [ "${1:-A}" = A ]; then
  for i in 1 2 3; do ./incident.sh 20 4 16 > out/incident-$i.txt 2>&1; sleep 5; done
  ./run-reqlat.sh 20 > out/reqlat-quiet.txt 2>&1; sleep 3
  ./run-reqlat.sh 20 - 16 > out/reqlat-backup.txt 2>&1; sleep 3
  ./run-reqlat.sh 10 1 > out/reqlat-cpu1.txt 2>&1; sleep 3
  ./run-fsynclat.sh 20 16 > out/fsynclat.txt 2>&1; sleep 3
  ./run-sqlslow.sh 20 16 > out/sqlslow.txt 2>&1; sleep 3
  ./run-flightrec.sh 250 16 > out/flightrec.txt 2>&1
  cp /tmp/flightrec-dump.txt out/; sleep 3
  ./run-bt.sh 15 16 > out/bt.txt 2>&1
  for i in 1 2 3; do ./run-fix.sh 10 > out/fix-$i.txt 2>&1; sleep 5; done
elif [ "$1" = C ]; then  # the runs that needed the do_fsync fix
  ./run-fsynclat.sh 20 16 > out/fsynclat.txt 2>&1; sleep 3
  ./run-flightrec.sh 250 16 > out/flightrec.txt 2>&1
  cp /tmp/flightrec-dump.txt out/; sleep 3
  ./run-bt.sh 15 16 > out/bt.txt 2>&1
else
  ./run-overhead.sh 20 4 > out/overhead.txt 2>&1
  TOOLS="none sqlslow" ./run-overhead.sh 20 1 > out/overhead-1.txt 2>&1
fi
