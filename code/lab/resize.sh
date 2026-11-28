#!/bin/sh
# Change a lab VM's machine type, e.g. to e2-medium (4 GB) for a long build
# session and back to the free e2-micro afterwards.  The disk is kept; the VM
# reboots, and the external IP address may change.
# Usage: ./resize.sh NAME MACHINE
set -e
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: resize.sh NAME MACHINE}; TYPE=${2:?usage: resize.sh NAME MACHINE}
gcloud compute instances stop "$NAME" --project="$PROJECT" --zone="$ZONE" --quiet
gcloud compute instances set-machine-type "$NAME" --project="$PROJECT" \
  --zone="$ZONE" --machine-type="$TYPE"
gcloud compute instances start "$NAME" --project="$PROJECT" --zone="$ZONE" --quiet
"$(dirname "$0")/wait.sh" "$NAME"
