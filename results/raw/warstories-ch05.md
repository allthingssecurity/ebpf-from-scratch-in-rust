# War stories, chapter 5

## 1. AtomicU64 on CPU v4: the type exists, fetch_add doesn't

Chapter 1 could not use `AtomicU64` (war story 3 in OUTLINE.md). research/facts.md says the type exists only for
BPF CPU v4, so we tried building a counter with `AtomicU64::fetch_add` for the default CPU, v3 and v4
(`code/ch05-maps/atomic-check.sh`, `results/raw/ch05-atomic-check.txt`):

    == target-cpu=generic
    error[E0432]: unresolved import `core::sync::atomic::AtomicU64`
    == target-cpu=v3
    error[E0432]: unresolved import `core::sync::atomic::AtomicU64`
    == target-cpu=v4
    error[E0599]: no method named `fetch_add` found for reference `&Atomic<u64>` in the current scope

Cause (read in core's source, rust-src of nightly-2026-11-25): `fetch_add` and the other read-modify-write methods
are compiled only under `cfg(target_has_atomic = "64")`; rustc sets that cfg only when the target supports
compare-and-swap, and the BPF target spec says `atomic_cas: false`. With v4 the max atomic width becomes 64, which
gives `target_has_atomic_load_store = "64"`: the type with load and store, nothing else. So `-C target-cpu=v4`
builds a core in which AtomicU64 can't count. The fix we used: the nightly intrinsic
`core::intrinsics::atomic_xadd`, which LLVM turns into the BPF atomic add instruction on the default CPU.

Side effect worth knowing: each `-C target-cpu` builds its own copy of `core` (4 minutes for the three CPU versions
on the e2-medium), so atomic-check.sh gives v3 and v4 their own target folders and leaves the book's shared
`target-ebpf` alone.

## 2. The baseline doubled between two runs

The first version of ctrbench ran each mode once for 5,000,000 calls per CPU, one after the other
(`results/raw/ch05-counters-firstrun.txt`). With nothing attached, a getppid() call took 1,195 ns in run 1 and
2,395 ns in run 2, and the "per-CPU is slower than atomic" result of run 1 (121 vs 82 ns per program run) reversed in
run 2. The lost counts were stable (157,502, 167,675, 159,060 of 10,000,000) but no timing was. The e2-medium's
vCPUs are shared-core and Google documents a sustained 50% per vCPU with bursts, which fits a machine that ran fast
for the first 40 seconds and at half speed after; other writers' jobs ran just before ours. Fix: ctrbench now
alternates the four modes in short rounds (500,000 calls) and reports the minimum and median per mode.

## 3. perf buffer: lost events that are never reported

In `results/raw/ch05-events.txt` the ring buffer's "received + dropped" always equals "attempted". The perf buffer's
doesn't: in the first 16 KiB run 757,285 received + 1,167,424 reported lost = 1,924,709 of 2,000,000; 75,291 events
were neither delivered nor counted as lost when the reader stopped. The kernel reports perf losses by writing a
PERF_RECORD_LOST record into the same buffer, and it can only do so once there is room again; losses after the last
time the buffer drained are never reported. With the ring buffer the program itself sees the failed reserve and
counts it.

## 4. The intrinsic works until you use its result

`atomic_xadd` compiled to one `lock *(u64 *)(r0 + 0x0) += r1` on the default CPU (results/raw/ch05-objdump-atomic.txt).
Storing the value it returns (`xadd-try-ebpf`) needs the fetching atomic, which BPF CPU v1 lacks, and the build
fails in bpf-linker, not in rustc:

    ERROR llvm: src/main.rs:17:26: in function count_fetch i32 (ptr): Invalid usage of the XADD return value
    Error: LLVM issued diagnostic with error severity

(results/raw/ch05-xadd-fetch.txt)

## 5. A 64-entry LRU table holds 44

With CLIENTS shrunk to 64 entries and 300 clients, the table ended with 44 entries, in both runs
(results/raw/ch05-lru.txt). Not a bug: the kernel's docs say each CPU borrows free nodes in batches, limited so that
all CPUs together reserve at most half the map. A small LRU map never fills to its nominal size on a multi-CPU
machine; size it with headroom.
