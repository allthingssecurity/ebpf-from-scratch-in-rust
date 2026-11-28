# War stories, chapter 15

## 1. The first scheduler lost to the default one, and the cause was a constant that wasn't

The first version of shopsched (no preemption, `scx_bpf_dsq_insert(p, SHOP_DSQ, SCX_SLICE_DFL, ...)`) made the shop
slower than doing nothing: with the batch job running, products went from 18.2 req/s (fair class, default weights) to
13.8 req/s, checkout p99 from 163 ms to 249 ms (results/raw/ch15-round1-v1.txt). The scheduler itself said it had
enqueued 20,969 shop tasks in 20 s. Re-measured later in rested rounds with no VM pauses (story 7), with the first
version's behaviour rebuilt by code/ch15-sched/why/no-enums.patch: 12.6 and 11.2 products/s against 21.8 for the fair
class (results/raw/ch15-variants-rested-1.txt, -2.txt).

Cause, proved from the headers and the kernel source: in the kernel's v7.0 sched_ext headers, `SCX_SLICE_DFL` is not
a number. `enums.autogen.bpf.h` has

```
const volatile u64 __SCX_SLICE_DFL __weak;
#define SCX_SLICE_DFL __SCX_SLICE_DFL
```

and the C loaders fill these variables from the kernel's BTF with `SCX_ENUM_INIT(skel)` (compat.h, enums.h) before
loading. Our Rust loader didn't, so `SCX_SLICE_DFL` was 0 at run time, and so was `SCX_KICK_PREEMPT`. The kernel
treats a slice of 0 as "keep the current one" (kernel/sched/ext.c v7.0, scx_bpf_dsq_insert___v2:
`if (slice) p->scx.slice = slice; else p->scx.slice = p->scx.slice ?: 1;`), so a shop task that had used up its slice
got 1 ns and was thrown off the CPU at the next tick, every tick. Nothing failed: the verifier was happy and the
scheduler ran.

Fix: the loader reads `SCX_SLICE_DFL` (enum scx_public_consts, an ENUM64) and `SCX_KICK_PREEMPT` (enum scx_kick_flags)
from `/sys/kernel/btf/vmlinux` with libbpf-rs's `Btf` and writes them into the read-only data before load. The scx
project's Rust schedulers do the same through scx_utils.

## 2. No preemption: a woken shop task waits for batch's slice to end

With the constants fixed but no preemption (`--no-preempt`), products ran at 16.2 req/s, checkout p99 213 ms
(results/raw/ch15-variants-1.txt), still worse than the fair class; rested re-measurement: 18.1 and 17.1 req/s against
21.8 (ch15-variants-rested-*.txt). sched_ext does not preempt a running task when a
more important one is queued; the BPF scheduler must kick the CPU (`scx_bpf_kick_cpu(cpu, SCX_KICK_PREEMPT)`). With
the kick (17,491 kicks in 20 s), products went to 28.4 req/s and checkout p99 to 116 ms in the same round; rested:
33.2 and 32.3 req/s.

## 3. A shorter shop slice did not help (unrested runs only)

`--shop-slice-ms 3` (instead of 20) gave products 24.9 req/s, checkout p99 122 ms, against 28.2 and 111 for the
default in the same round (results/raw/ch15-variants-2.txt). Left at 20 ms.

## 4. systemd quietly undid cpu.idle

Writing 1 to /sys/fs/cgroup/batch.slice/cpu.idle and then starting the batch job with systemd-run gave the same
numbers as no setting at all (results/raw/ch15-variants-3.txt). Reading the file back after the job started showed 0:
systemd 255 rewrites the slice's cpu attributes when it starts a unit in it. Setting it through systemd
(`systemctl set-property --runtime batch.slice CPUWeight=idle`) keeps it at 1
(results/raw/ch15-cpuidle-check.txt).

## 5. SCHED_IDLE inside a cgroup does nothing against other cgroups

Running the batch job with `CPUSchedulingPolicy=idle` (SCHED_IDLE) left the shop nearly as slow as plain batch
(products 19.9 vs 18.6 req/s, results/raw/ch15-variants-4.txt): a task's policy and weight count only against its
siblings in the same cgroup, and the stress-ng workers were alone in theirs. At the top level, batch.slice still had
weight 100.

## 6. The two vCPUs are one core

`lscpu` on ebpf2: "Thread(s) per core: 2", "Core(s) per socket: 1". The e2-medium's two vCPUs are two hyperthreads
of one physical core, so the batch job running on one vCPU slows the shop on the other even when the scheduler gives
the shop every CPU it asks for. No scheduler policy that keeps the batch job running can remove that.

## 7. Two speeds: the VM was being paused (e2-medium CPU bursting)

Symptom: 3 of 11 shopsched runs (and, it turned out, plain batch and CPUWeight=idle runs too) fell into a slow mode:
checkout p50 almost unchanged, but p99 and max of every endpoint near 200 ms, products/s down by a third. The slow
mode lasted minutes, then went away by itself.

Ruled out, with evidence (results/raw/ch15-investigate-*.txt):
- Misclassification: a debug build counted batch-queue enqueues whose comm was not stress-ng-cpu: 0 in every run.
- Lost dispatches: dispatch calls that found nothing while a queue held tasks: 0 for batch, at most 1 for shop.
- Kicks: about one kick per two shop enqueues in fast and slow runs alike.
- The scheduler itself: in slow phases CPUWeight=idle (fair class, no eBPF) fell just as far (18 to 19 products/s
  instead of 28, p99 about 225 ms; ch15-host-h5.txt to h9.txt). The anti-starvation rescues (27 to 71 per run) only
  happen in slow phases: they are a consequence; a 125 ms pause of the VM is longer than the rule's 100 ms, so after
  a pause any queued batch task looks starved.
- The network: TcpRetransSegs, TCPTimeouts, ListenOverflows, ListenDrops all 0 in slow runs (ch15-investigate-net*).
- Memory pressure: no allocation stalls or THP activity worth a mention (vmstat), the database is 600 KB.

What the slow runs showed: fsync calls of the backend taking 64 to 256 ms, disk requests of 64 to 256 ms, and
shop-backend threads (and jbd2) waiting 64 to 128 ms for a CPU after a wake-up, even under the fair class
(ch15-investigate-w5.txt). The decisive test was cyclictest: SCHED_FIFO priority-99 threads, one per vCPU, which no
Linux scheduling class can hold back, saw a maximum wake-up delay of 125 ms on both vCPUs during slow runs
(ch15-investigate-hiccup.txt; 61 to 105 wake-ups over 400 us per vCPU in 40 s, in the shopsched, shop-alone and CPUWeight=idle runs alike). When both vCPUs stop at once for
125 ms, the VM is not running.

Cause: the e2-medium is a shared-core machine. Google's documentation: it sustains two vCPUs "each at 50% of CPU
time, totaling 100% CPU time"; "each vCPU can burst up to 100% of CPU time, for short periods"; at 100% utilization a
burst lasts 120 s (a token bucket). Our experiment ran both vCPUs at 100% for 20 s at a time, back to back, so the
bucket ran dry after a few minutes and the host then paused the VM for up to 125 ms at a time. burst.sh shows it
directly: after a short idle (`burst.sh 10 240`), stress-ng on both vCPUs, cyclictest in 10 s windows: maximum wake-up delay 51 to 5,404
us for the first 110 s, then 124,553 to 125,314 us in every window from t=120 s to t=240 s (results/raw/ch15-burst.txt). Rerun with a measured 10-minute rest (`burst.sh 600 240`): 59 to 7,144 us for the first 110 s, then 124,595 to 125,583 us in every window from t=120 s to t=240 s (results/raw/ch15-burst-rest600.txt).
The guest's steal time stayed at 0 to 6 centiseconds per run throughout, so /proc/stat does not show the throttling.
Why it hurt the shop so much: the backend serialises requests on one database mutex and holds it across fsync, so a
125 ms pause of the vCPU holding it, or of the disk completion path, stalls every request behind it.

Fix: not in shopsched. The comparison is now run with 60 s idle before every run (REST=60 in round.sh, final.sh) and
cyclictest beside every run, so each result says whether the VM was paused.

## 8. Moving labs

The writing started on ebpf1, whose lock queue grew to ten jobs; the ch15 setup job waited 32 minutes and was then
cancelled. All chapter 15 and 16 results come from ebpf2 (same machine type and kernel), which also runs the shop.
stress-ng was installed there by code/ch15-sched/setup.sh.
