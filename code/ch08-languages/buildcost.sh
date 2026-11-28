#!/bin/sh
# Cold build time of each version (fresh output folders; downloaded crates
# and Go modules already cached), binary sizes and shared libraries.
cd "$(dirname "$0")"
. ~/.cargo/env
export PATH=$PATH:/usr/local/go/bin
T=$(mktemp -d)
t() { /usr/bin/time -f "%e" "$@" 2>&1 >/dev/null | tail -1; }
for r in 1 2 3; do
  rm -rf "$T"/*
  make -s -C c clean; rm -f bpf/vmlinux.h
  c=$(t make -s -C c)
  a1=$(export CARGO_TARGET_DIR=$T/k; cd execsnoop-ebpf && t cargo build -q --release)
  a2=$(export CARGO_TARGET_DIR=$T/u; cd execsnoop && t cargo build -q --release)
  rs=$(export CARGO_TARGET_DIR=$T/rs; cd libbpf-rs && t cargo build -q --release)
  go=$(export GOCACHE=$T/go CGO_ENABLED=0; cd go &&
       t sh -c "go generate && go build -o execsnoop-go .")
  echo "run $r: c ${c}s, aya kernel ${a1}s + loader ${a2}s, libbpf-rs ${rs}s, go ${go}s"
done
rm -rf "$T"
echo "--- sizes (bytes) and shared libraries"
for f in ../target/release/execsnoop c/execsnoop-c ../target/release/execsnoop-rs \
         go/execsnoop-go python/execsnoop.py; do
  echo "$f $(stat -c %s $f)"
  ldd $f 2>&1 | awk '{print "    " $1}' | grep -v -e linux-vdso -e ld-linux
done
echo "--- BCC: packages and the libraries libbcc pulls in"
dpkg-query -W -f '${Package} ${Version} ${Installed-Size} KiB\n' \
  python3-bpfcc libbpfcc
ldd /usr/lib/x86_64-linux-gnu/libbcc.so.0 | awk '{print $3}' | grep / |
  xargs -r stat -L -c "    %n %s" | sort -k2 -n | tail -6
