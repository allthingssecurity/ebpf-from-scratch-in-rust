# War stories, chapter 11

## 1. Native XDP refused on Google's virtio-net

What happened: `xdpdrop ens4 native` on ebpf1 (e2-medium, kernel 7.0.0-1018-gcp, driver virtio_net) failed:

```
Error: attach to ens4 in native mode
Caused by:
    0: netlink error: ["virtio_net: XDP expects header/data in single page, any_header_sg required"]
    1: Invalid argument (os error 22)
```

(results/raw/ch11-attach.txt). Aya first tried `bpf_link_create`, got EINVAL, fell back to the netlink attach,
and the netlink reply carried the driver's extack message.

Cause, proved: virtio_net.c (v7.0) refuses XDP when `vi->mergeable_rx_bufs && !vi->any_header_sg`, and sets
`any_header_sg` only for devices offering VIRTIO_F_ANY_LAYOUT (bit 27) or VIRTIO_F_VERSION_1 (bit 32). The feature
bits of ens4 (`/sys/class/net/ens4/device/features`, results/raw/ch11-virtio-features.txt): MRG_RXBUF 1,
ANY_LAYOUT 0, VERSION_1 0. Google's virtio-net device is a legacy (pre-1.0) device with mergeable receive buffers,
so native XDP can't work on it, whatever the kernel version. Generic mode attached fine.

## 2. gVNIC on an e2-medium has one queue, and XDP wants two

What happened: recreated client1 with `--network-interface=nic-type=GVNIC,...` to try Google's own NIC. Driver
gve, "GQI QPL queue format", "Max TX queues 1, Max RX queues 1". Native attach failed:

```
gve: XDP load failed: The number of configured RX queues should be equal to the number of configured TX queues
and the number of configured RX/TX queues should be less than or equal to half the maximum number of RX/TX queues
```

(results/raw/ch11-attach-gve.txt). With a maximum of 1 there is no configuration that is at most half of it.
Not tested: bigger machine types, which get more queues.

## 3. softirq 0 %, system 98 %

What happened: the first XDP measurement reported `softirq 0.0%` and `sys 98.1%` from /proc/stat, while the run
without any filter reported `softirq 67.4%` (results/raw/ch11-measure-first.txt). Packet processing is softirq
work in both cases, so the split looked wrong.

Cause: the kernel is built without CONFIG_IRQ_TIME_ACCOUNTING (`# CONFIG_IRQ_TIME_ACCOUNTING is not set` in
/boot/config-7.0.0-1018-gcp). Without it, /proc/stat charges a tick to "softirq" only when the tick lands while
softirqs run on the way out of an interrupt; when the softirq work has been handed to the ksoftirqd threads (it is
when the load is high), the time is charged to "system". measure.sh now reports busy = 100 % minus idle and
iowait, per CPU, and does not split it.

## 4. bpftool's JSON for a map with BTF

The first measure.sh read the XDP drop counter with `bpftool map dump name TOTALS -j` and summed `values[].value`.
It crashed with `TypeError: unsupported operand type(s) for +: 'int' and 'list'`: with BTF, `-j` gives the raw
key and values as lists of hex bytes and the typed version under a separate `formatted` key. measure.sh now takes
the drop count from xdpdrop's own per-second output.

## 5. The flood froze the measurement, even at real-time priority

What happened: the first full round of measure.sh (results/raw/ch11-measure-starved.txt) had runs where IP's
InReceives and the iptables DROP counter did not move at all in 15 seconds and both CPUs were "1 % busy", while
the NIC's rx counter said 900 to 1,600 thousand packets per second had arrived:

```
iptables-input  sent  2035  rx   900  ip     0  dropped     0 kpps  busy cpu0   1% cpu1   1%
iptables-raw    sent  1981  rx  1617  ip     0  dropped   113 kpps  busy cpu0  17% cpu1   5%
```

First guess: the measuring shell, an ordinary process, lost the CPU to the ksoftirqd threads and read its
counters seconds late. So measure-all.sh was made to re-execute itself under `chrt -f 50` (SCHED_FIFO, which beats
any ordinary thread). The second round (results/raw/ch11-measure-rt.txt) had the same kind of nonsense
(`iptables-input ... rx 604 ip 21 dropped 73 kpps busy cpu0 3%`). The guess was wrong.

timeline.sh settled it: a SCHED_FIFO loop that sleeps one second and prints counter deltas
(results/raw/ch11-timeline.txt). During a 20-second flood it printed two lines, not twenty:

```
  t      rx    ipin   noect  noport sn_proc sn_drop busy0 busy1
  3    850k   8435k   8394k      0k   6176k      0k   97%   97%
  4   8409k    824k    866k      0k   3083k      0k   63%   64%
  5      0k      0k      0k      0k      0k      0k    5%    5%
```

and every later line was zero: the flood was over. One `sleep 1` took about ten seconds. The two lines together
add up to 9,259 thousand packets, and the iptables DROP counter read afterwards said 9,260,060: the counters were
right, the clock of the reader was not. Cause, as far as I proved it: even a SCHED_FIFO task did not get the CPU
during the flood, so the receive work was not running in a thread the scheduler could push aside. It runs as softirqs on the way out of the
network interrupts, which preempt every task whatever its scheduling class, real-time included, and at this rate
there is hardly a gap between them. User space on ebpf1 practically stops for the length of the flood (which is also
what the shop experienced: 4 requests in 20 seconds). Fix: measure.sh now reads every counter only before and after
the flood, when the machine is idle, and divides by the flood's duration as pktgen measured it on client1. With that,
NIC rx and the configuration's drop counter agree to within a few packets.

## 6. pktgen's rate limit and bursts

cost.sh's first run asked pktgen for 400,000 packets per second (`ratep`), with `burst 8` left in from the flat-out
flood. ebpf1 then received 693 to 1,441 thousand packets per second (results/raw/ch11-cost-first.txt), and the
"fixed rate" comparison was another saturation test. With `burst 1` the same command gives exactly the rate asked
for (`200000pps 102Mb/sec` in a five-second test). flood-udp.sh now uses burst 1 whenever a rate is given.
