#!/bin/sh
# Runs inside a lab VM: build every chapter from a clean tree, in order, and
# report which ones build. Usage: sh ~/code/lab/verify-build.sh [chNN-dir ...]
cd ~/code || exit 1
. ~/.cargo/env
[ $# -gt 0 ] || set -- $(ls -d ch[0-9][0-9]-* | sort)
for d in "$@"; do
  if [ "$d" = ch06-loading ]; then step="sh -c 'cd ch06-loading && ./setup-tools.sh && ./fetch-btf.sh && ./gen-bindings.sh && ./build.sh'"
  elif [ -x "$d/build.sh" ]; then step="$d/build.sh"
  elif [ "$d" = ch01-hello ]; then step="sh -c 'cd ch01-hello/hello-ebpf && cargo build -q --release && cd ../hello && cargo build -q --release'"
  else echo "SKIP  $d (no build.sh)"; continue; fi
  start=$(date +%s)
  if eval "$step" >"/tmp/verify-$d.log" 2>&1; then r=OK; else r=FAIL; fi
  echo "$r  $d  $(( $(date +%s) - start )) s"
  [ $r = OK ] || tail -15 "/tmp/verify-$d.log" | sed 's/^/      /'
done
