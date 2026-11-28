#!/bin/sh
# Runs inside the lab VM: swap for clang on a 1 GB machine, then the toolchain.
set -e
if ! swapon --show | grep -q /swapfile; then
  sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null && sudo swapon /swapfile
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
# bpftool ships in linux-tools for the running kernel (here the -gcp flavour).
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  clang llvm llvm-dev libbpf-dev libelf-dev zlib1g-dev libcap-dev \
  binutils-dev libssl-dev make gcc pkg-config git zstd bpftrace >/dev/null
# Ubuntu's linux-tools package for the 7.0 kernel no longer contains bpftool,
# so build it from the upstream repository at a fixed release.
BPFTOOL_TAG=v7.8.1
if ! /usr/local/sbin/bpftool version 2>/dev/null | grep -q "${BPFTOOL_TAG#v}"; then
  rm -rf ~/bpftool-src
  git -c advice.detachedHead=false clone -q --depth 1 --branch "$BPFTOOL_TAG" --recurse-submodules \
    --shallow-submodules https://github.com/libbpf/bpftool ~/bpftool-src
  make -s -C ~/bpftool-src/src -j2 >/dev/null
  sudo make -s -C ~/bpftool-src/src install >/dev/null
fi

# Rust: stable for user-space programs, nightly with the standard library's
# source for the eBPF target (bpfel-unknown-none needs -Z build-std=core).
if [ ! -x ~/.cargo/bin/rustup ]; then
  curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal
fi
. ~/.cargo/env
rustup toolchain install nightly-2026-11-25 --profile minimal --component rust-src >/dev/null 2>&1
# bpf-linker links the eBPF crates into one object; the release ships a static
# binary, which saves compiling it against LLVM on a 1 GB machine.
LINKER_TAG=v0.13.0
if ! bpf-linker --version 2>/dev/null | grep -q "${LINKER_TAG#v}"; then
  curl -sSfL "https://github.com/aya-rs/bpf-linker/releases/download/$LINKER_TAG/bpf-linker-x86_64-unknown-linux-musl.tar.zst" \
    | zstd -dc | tar -x -C ~/.cargo/bin
fi
echo "kernel $(uname -r)"; clang --version | head -1
/usr/local/sbin/bpftool version
rustc --version; rustc +nightly-2026-11-25 --version; bpf-linker --version
ls -l /sys/kernel/btf/vmlinux
