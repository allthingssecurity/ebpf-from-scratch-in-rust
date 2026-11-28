# Shared by the run scripts.
T=../target/release
# cpu_ticks [PID]: CPU time used so far, in clock ticks, by one process
# (utime + stime from /proc/PID/stat) or by the whole machine (all
# non-idle time from /proc/stat).
cpu_ticks() {
  if [ -n "$1" ]; then awk '{print $14 + $15}' "/proc/$1/stat"
  else awk '/^cpu / {print $2 + $3 + $4 + $7 + $8}' /proc/stat; fi
}
# steal_ticks: time the hypervisor gave this VM's vCPUs to someone else.
steal_ticks() {
  awk '/^cpu / {print $9}' /proc/stat
}
# shop_cpu CUSTOMERS: CPU use of the backend and of the machine over 10 s
# of load. 100% = one CPU; the machine has two.
shop_cpu() {
  shop-load 127.0.0.1:80 15 "$1" >/dev/null &
  sleep 3
  pid=$(pgrep -x shop-backend)
  tck=$(getconf CLK_TCK)
  b0=$(cpu_ticks "$pid"); m0=$(cpu_ticks); s0=$(steal_ticks)
  sleep 10
  b1=$(cpu_ticks "$pid"); m1=$(cpu_ticks); s1=$(steal_ticks)
  echo "shop-backend: $(( (b1 - b0) * 100 / (10 * tck) ))% of one CPU"
  echo "whole machine: $(( (m1 - m0) * 100 / (10 * tck) ))% of one CPU (2 CPUs)"
  echo "stolen by the hypervisor: $(( (s1 - s0) * 100 / (10 * tck) ))%"
  wait
}
