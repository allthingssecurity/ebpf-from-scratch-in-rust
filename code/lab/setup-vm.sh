#!/bin/sh
# Install swap and the eBPF toolchain on a lab VM.  Usage: ./setup-vm.sh NAME
cd "$(dirname "$0")"
NAME=${1:?usage: setup-vm.sh NAME}
./copy-to.sh "$NAME" inside-vm-setup.sh && ./on.sh "$NAME" 'sh inside-vm-setup.sh'
