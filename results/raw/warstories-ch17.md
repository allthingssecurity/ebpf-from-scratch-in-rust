# War stories, chapter 17

## 1. The first bill charged every request's start to "other"

The first version charged CPU time to the thread's current row as it went, and a request sat in row 0 ("other")
until a handler's uprobe said which endpoint it was. The first run showed `shopwatch_cpu_ns_total{endpoint="other"}
7278720` with `requests_total{endpoint="other"} 0`: 7.3 ms of CPU for requests that all ended up counted elsewhere
(the URL parsing in `handle()` before the handler runs). Fix: each request keeps its own bill in the per-thread
entry and pays it into its final row when `handle()` returns. After the fix row 0 was 0 everywhere. A side effect:
requests still in flight at a scrape are not yet in the totals.

## 2. Received bytes never land on a request

`net_rx` is 0 for every endpoint except checkout (164 bytes: the payment API's reply), although `tcp_cleanup_rbuf`
ran about 6,600 times in 5 s of load (results/raw/ch17-cpu-check.txt). tiny_http has read the request from the
socket before it calls `handle()`, so the bytes arrive outside any request's bill and land in the "none" row. Same
reason for most of the 2% gap between CPU charged to requests and the backend cgroup's CPU (98%,
results/raw/ch17-cost.txt). Attribution by thread works only for work the request's own thread does inside the
probed function.

## 3. Most disk writes are not the backend's

The "none" row held about 100 MB of block I/O per 30 s run while the requests' bills held about 47 MB. bpftrace on
the same tracepoint, by thread name, 20 s (results/raw/ch17-disk-who.txt): shop-backend 28.1 MB, `jbd2/sda1-8`
48.4 MB, kworkers 22.7 MB. ext4's journal thread commits the metadata of every fsync the backend asks for, and
writeback threads flush pages; neither runs in the request's thread. The first single 5-s run right after a build
showed 252 MB in "none": the build's output being written back.

## 4. upgrade.sh hung after the new agent started

`shop-load ... &`, then the agent restarted with `start_agent` (which runs it in the background), then `wait`:
`wait` with no argument waits for every background job, including the new agent, which never exits. Fix: `wait
$load`. Chapter 12 met the same thing.

## 5. The service could not attach a uprobe: CAP_PERFMON is not enough

As a systemd service with `CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_DAC_READ_SEARCH`, shopwatch created and pinned all
its maps, attached the tracepoints and kprobes, and failed at the first uprobe: "`perf_event_open` failed ...
Permission denied (os error 13)" (results/raw/ch17-caps.txt). Adding CAP_SYS_ADMIN made it work; CAP_SYS_PTRACE or
CAP_DAC_OVERRIDE did not, and neither did `kernel.perf_event_paranoid=2` instead of Ubuntu's 4. Cause, kernel v7.0
`kernel/events/core.c` line 11562: `perf_uprobe_event_init()` checks `capable(CAP_SYS_ADMIN)`, while
`perf_kprobe_event_init()` checks `perfmon_capable()`. Fix without CAP_SYS_ADMIN: `#[uprobe(multi)]` and
`#[uretprobe(multi)]` in aya-ebpf, which Aya attaches with a `BPF_TRACE_UPROBE_MULTI` link (kernel 6.6+);
`bpf_uprobe_multi_link_attach()` makes no CAP_SYS_ADMIN check. Same loader code, same cookies.
https://github.com/torvalds/linux/blob/v7.0/kernel/events/core.c#L11562
