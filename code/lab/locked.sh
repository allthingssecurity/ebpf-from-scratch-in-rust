#!/bin/sh
# Like on.sh, but holds a lock on the VM while the command runs, so two people
# (or two writers) never build or measure at the same time on a 2-CPU machine.
# Usage: ./locked.sh NAME 'command'
. "$(dirname "$0")/env.sh"
NAME=${1:?usage: locked.sh NAME command}; shift
gcloud compute ssh "$NAME" --project="$PROJECT" --zone="$ZONE" --quiet --verbosity=error \
  --command="flock \$HOME/.vm.lock sh -c '. \$HOME/.cargo/env; $*'"
