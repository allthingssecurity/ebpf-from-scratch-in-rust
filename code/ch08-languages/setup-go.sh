#!/bin/sh
# Once: install Go, then record cilium/ebpf v0.22.0 and its bpf2go tool in
# go.mod and go.sum.
set -e
cd "$(dirname "$0")"
./install-go.sh
cd go
/usr/local/go/bin/go get -tool github.com/cilium/ebpf/cmd/bpf2go@v0.22.0
/usr/local/go/bin/go mod tidy
cat go.mod
