#!/bin/sh
# Install veristat (a prebuilt static binary from libbpf/veristat, pinned
# and checked against its published sha256) and try it on our parsers.
# veristat loads every program of an object file and prints one line each:
# verdict, instructions processed, states. It opens objects with libbpf,
# which refuses Aya's (section 4.11).
set -e
cd "$(dirname "$0")"
V=v0.5.1
DIR=$HOME/veristat-$V
if [ -z "$(find "$DIR" -name veristat -type f 2>/dev/null)" ]; then
  rm -rf "$DIR"; mkdir -p "$DIR" && cd "$DIR"
  URL=https://github.com/libbpf/veristat/releases/download/$V
  curl -sSfLO "$URL/veristat-$V-amd64.tar.gz"
  curl -sSfLO "$URL/veristat-$V-amd64.tar.gz.sha256sum"
  # The sum file names the tarball veristat-main-amd64.tar.gz; check the
  # hash against the file we actually downloaded.
  echo "$(cut -d" " -f1 veristat-$V-amd64.tar.gz.sha256sum)  veristat-$V-amd64.tar.gz" |
    sha256sum -c
  tar -xzf "veristat-$V-amd64.tar.gz"
  cd - >/dev/null
fi
VS=$(find "$DIR" -name veristat -type f | head -1)
chmod +x "$VS"
OBJ=../target-ebpf/bpfel-unknown-none/release/parsers
echo "\$ veristat --version"; "$VS" --version 2>&1 || true
# -d: libbpf's debug output, which says why it can't open the object.
echo "\$ sudo veristat -d parsers"
sudo "$VS" -d "$OBJ" 2>&1 | grep -v "found program" || true
# The same object without nullunwrap, built into its own target folder.
(cd parsers-ebpf && CARGO_TARGET_DIR=$HOME/target-ebpf-veristat \
  cargo build -q --release --no-default-features)
OBJ2=$HOME/target-ebpf-veristat/bpfel-unknown-none/release/parsers
echo "\$ sudo veristat -d parsers   # built without nullunwrap"
sudo "$VS" -d "$OBJ2" 2>&1 | grep -v "found program" || true
