#!/bin/sh
# Runs inside the lab VM: which tools we have, and where bpftool lives.
. ~/.cargo/env
echo "\$ uname -r"; uname -r
echo "\$ clang --version | head -1"; clang --version | head -1
echo "\$ bpftrace --version"; bpftrace --version
echo "\$ /usr/local/sbin/bpftool version"; /usr/local/sbin/bpftool version
echo "\$ rustc --version"; rustc --version
echo "\$ rustc +nightly-2026-11-25 --version"; rustc +nightly-2026-11-25 --version
echo "\$ bpf-linker --version"; bpf-linker --version
echo "\$ which -a bpftool"; which -a bpftool
echo "\$ /usr/sbin/bpftool version   # Ubuntu's wrapper from linux-tools"
/usr/sbin/bpftool version 2>&1
echo "\$ ls /usr/lib/linux-tools/\$(uname -r)/"
ls "/usr/lib/linux-tools/$(uname -r)/" 2>&1
echo "\$ ls /usr/local/bin/bpftool"; ls /usr/local/bin/bpftool 2>&1
echo "\$ swapon --show"; swapon --show
