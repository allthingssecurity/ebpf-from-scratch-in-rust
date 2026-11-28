#!/bin/sh
# Build the chapter's tools and run its experiments in the order the
# chapter quotes them: scribble (16.3), the defences (16.4), bpfaudit (16.6).
set -e
cd "$(dirname "$0")"
./build.sh
./scribble.sh
./defences.sh
./audit.sh
