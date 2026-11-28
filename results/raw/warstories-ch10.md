# War stories, chapter 10

## 1. get_stackid is not where the context is

First build of cpuprof-ebpf: `error[E0432]: unresolved import
aya_ebpf::programs::StackIdContext` and `no method named get_stackid found for
struct PerfEventContext`. aya-ebpf 0.3.0 puts the sealed `StackIdContext` trait
in `aya_ebpf::programs::tracing` and does not re-export it from `programs`. Fix:
`use aya_ebpf::programs::tracing::StackIdContext`.

## 2. The first flame graph was one frame deep

First profile of the busy shop (results/raw/ch10-profile-first-100hz.txt):
1,441 samples in shop-backend, 1,066 of them in score, but only 17 had
shop_backend::search on the stack and 5 had handle; the folded stacks start
`shop-backend;shop_backend::score;...`. bpf_get_stackid walks the user stack by
following saved frame pointers (rbp). Ubuntu 24.04's libraries and Rust's
precompiled std keep frame pointers; our own crate, built by cargo with
defaults, does not, so the walk stops at the first frame of shop code. Fix for
the experiment: fp-shop.sh rebuilds shop-backend with
`RUSTFLAGS="-C force-frame-pointers=yes"` into its own target folder and swaps
it in for the run (and back afterwards).

## 3. The profile ran at 100 Hz instead of 49

`sampling all CPUs at 100 Hz` although run-profile.sh passed 49. The shell
helper that measures CPU use (lib.sh) set `hz=$(getconf CLK_TCK)`, which is
100, overwriting the script's own `hz`. POSIX sh has no local variables; the
helper now uses `tck`.

## 4. Symbolizing a process that has exited

`Error: failed to open proc maps file /proc/73015/maps`: a short-lived process
(sampled while it ran) was gone when cpuprof symbolized at the end. The first
version stopped there; now such samples keep the frame `[exited]`. Production
profilers symbolize continuously, or cache each process's mappings while it
lives.

## 5. The overhead numbers moved more than the overhead

First overhead session, settings run one after another (no frame pointers,
results/raw/ch10-overhead-nofp.txt): none 176.3/174.0/174.2 req/s, 49 Hz
173.3/166.3/167.8, 999 Hz 156.1/123.2/148.3. Second session, same order
(results/raw/ch10-overhead-run2-*.txt): none 103.5 to 130.1, 49 Hz 133.5 to
146.5, i.e. "faster with the profiler". Third session, settings alternated
within each round (results/raw/ch10-overhead.txt): none 156.7/162.5/167.4,
49 Hz 153.9/168.9/160.3, 999 Hz 158.8/164.5/169.3. The eBPF program's own
time (bpf_stats) was 10 to 12 ms per 22 s at 49 Hz and 102 to 118 ms at
999 Hz, at most 0.5% of a CPU. The VM is an e2-medium, which Google documents
as sustaining 50% of each vCPU with bursts of up to 120 s; steal time read
as 0% in /proc/stat, so the throttling, if that is what it is, doesn't show
there. run-overhead.sh now alternates the settings.
