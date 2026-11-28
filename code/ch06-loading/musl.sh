#!/bin/sh
# One file to ship: the loader with the kernel half inside, linked
# statically against musl so it doesn't depend on the target's libc.
set -e
cd "$(dirname "$0")/corefield"
. ~/.cargo/env
cargo build -q --release --target x86_64-unknown-linux-musl
B=../../target/x86_64-unknown-linux-musl/release/corefield
file $B; ls -l $B ../../target/release/corefield
ldd $B 2>&1 || true
sudo $B rust
