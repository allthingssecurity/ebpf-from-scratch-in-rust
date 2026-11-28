#!/bin/sh
# Tools for this chapter: aya-tool (not on crates.io, so from Aya's git
# repository, pinned to the commit the chapter was written against), strace, and the musl target
# for a static loader.
set -e
. ~/.cargo/env
command -v strace >/dev/null || sudo apt-get install -y -qq strace
if ! command -v aya-tool >/dev/null; then
  t0=$(date +%s)
  cargo install --locked -q --git https://github.com/aya-rs/aya \
    --rev 056334844be94285d44ded19227f2807b6c1f96a aya-tool
  echo "aya-tool built in $(( $(date +%s) - t0 )) s"
fi
# aya-tool runs the bindgen command-line tool, which it doesn't install.
if ! command -v bindgen >/dev/null; then
  t0=$(date +%s)
  cargo install --locked -q bindgen-cli --version =0.73.2
  echo "bindgen-cli built in $(( $(date +%s) - t0 )) s"
fi
cargo install --list | grep -E "aya-tool|bindgen"
bindgen --version
aya-tool generate --help | head -20
rustup target add x86_64-unknown-linux-musl 2>&1 | tail -1
