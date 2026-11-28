#!/bin/sh
# Runs inside the lab VM: which capabilities each loader needs. We run the
# programs as our normal user, with only the listed capabilities, through
# setpriv (util-linux). Needs chapters 1 and 3 built.
R=$HOME/code/target/release
as() {   # as CAPS COMMAND...: run COMMAND as us, holding only CAPS
  caps=$1; shift
  sudo setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups \
    --inh-caps="-all$caps" --ambient-caps="-all$caps" -- "$@" 2>&1
}
for caps in "" ",+bpf" ",+bpf,+perfmon" ",+bpf,+perfmon,+dac_read_search"; do
  echo "--- hello (tracepoint) with: ${caps:-nothing}"
  as "$caps" "$R/hello" 1
done
for caps in ",+net_raw" ",+bpf" ",+bpf,+net_raw"; do
  echo "--- sockfilter (socket filter) with: $caps"
  as "$caps" "$R/sockfilter" 443 1
done
