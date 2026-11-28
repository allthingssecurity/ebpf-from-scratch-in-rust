#!/bin/sh
# Build all five execsnoops. Run inside the VM (after install-go.sh).
set -e
cd "$(dirname "$0")"
. ~/.cargo/env
export PATH=$PATH:/usr/local/go/bin
make -s -C c                          # also writes bpf/vmlinux.h
(cd execsnoop-ebpf && cargo build -q --release)
(cd execsnoop && cargo build -q --release)
(cd libbpf-rs && cargo build -q --release)
(cd go && go generate && CGO_ENABLED=0 go build -o execsnoop-go .)
echo built
