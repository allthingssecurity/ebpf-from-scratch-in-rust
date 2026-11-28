#!/bin/sh
# Runs inside a lab VM after verify-build.sh: run each chapter's experiments
# the way its text says, record exit status and output in ~/verify/.
# Usage: sh ~/code/lab/verify-run.sh [STEP ...]   (default: every step below)
cd ~/code || exit 1
. ~/.cargo/env
mkdir -p ~/verify
STEPS='
ch01|ch01-hello/run.sh
ch01-cpu|sh ch01-hello/cpu-check.sh
ch02|ch02-lab/run.sh
ch03|ch03-machine/run.sh
ch05-counters|ch05-maps/run-counters.sh
ch05-events|ch05-maps/run-events.sh
ch05-ipcount|ch05-maps/run-ipcount.sh
ch05-lru|ch05-maps/run-lru.sh
ch06|ch06-loading/all.sh
ch07-cpu|ch07-hooks/cpu-check.sh
ch07-ssl|ch07-hooks/sslsniff.sh
ch07-nd|ch07-hooks/ndrec.sh
ch07-vdso|ch07-hooks/vdso-check.sh
ch08|ch08-languages/run.sh
ch09|ch09-tracing/run-all.sh A
ch10|ch10-profiling/run-all.sh
ch12-guard|ch12-tc/guard-test.sh
ch12-dscp|ch12-tc/dscp-test.sh
ch04|ch04-verifier/run.sh
ch13|ch13-chaos/run.sh
ch14|ch14-lsm/run.sh
ch16|ch16-limits/run.sh
ch17|ch17-design/run-all.sh
'
echo "$STEPS" | while IFS='|' read -r name cmd; do
  [ -n "$name" ] || continue
  if [ $# -gt 0 ]; then case " $* " in *" $name "*) ;; *) continue;; esac; fi
  start=$(date +%s)
  timeout 3600 sh -c "$cmd" >"$HOME/verify/$name.txt" 2>&1 </dev/null
  rc=$?
  echo "$name exit=$rc $(( $(date +%s) - start ))s"
done
