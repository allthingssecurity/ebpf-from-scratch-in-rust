# Shared by the run scripts: start and stop the agent, read its metrics.
T=$PWD/../target/release
CONF=${CONF:-$PWD/shopwatch.conf}
# start_agent OUTFILE: runs shopwatch in the background, waits until ready.
start_agent() {
  sudo "$T/shopwatch" "$CONF" >"$1" 2>&1 &
  until grep -q -E "metrics on|Error" "$1"; do sleep 0.1; done
}
stop_agent() {
  sudo pkill -x shopwatch
  while pgrep -x shopwatch >/dev/null; do sleep 0.1; done
}
scrape() { curl -s http://127.0.0.1:9187/metrics; }
# CPU time a cgroup has used so far, in microseconds.
cg_usec() { awk '/^usage_usec/ {print $2}' "/sys/fs/cgroup/$1/cpu.stat"; }
CGROUPS="shop.slice/shop-backend.service system.slice/nginx.service
payment.slice/shop-payment.service"
cg_all() { for g in $CGROUPS; do echo "$g $(cg_usec "$g")"; done; }
pin_all() {  # pin_all CPUS: the backend, nginx and the payment API
  for p in $(pgrep -x shop-backend) $(pgrep -x nginx) $(pgrep -x shop-payment)
  do sudo taskset -apc "$1" "$p" >/dev/null; done
}
