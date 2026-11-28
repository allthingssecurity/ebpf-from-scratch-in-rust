# Shared by the run scripts: start a tracer, wait until it has attached,
# then put load on the shop.
T=../target/release
# start_tracer OUTFILE COMMAND...: runs COMMAND with sudo in the background.
start_tracer() {
  out=$1; shift
  sudo "$@" >"$out" 2>&1 &
  until grep -q -i -E "tracing|recording|error" "$out"; do sleep 0.2; done
}
# The shop's backend: all threads on CPU 1 only, or back on both CPUs.
pin_shop() {
  for pid in $(pgrep -x shop-backend); do sudo taskset -apc "$1" "$pid" >/dev/null; done
}
