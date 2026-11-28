# War stories, chapter 16

## 1. The kernel's bpf_probe_write_user warning is gone

The plan was to show the dmesg line the kernel prints when a program that uses `bpf_probe_write_user` is loaded
("... is installing a program with bpf_probe_write_user helper that may corrupt user memory!"), which Red Canary's
detection guide tells defenders to look for. `scribble.sh` loaded such a program, and it did overwrite the target's
buffer (`eBPF!, world`), but `dmesg | grep bpf_probe_write_user` printed nothing (results/raw/ch16-scribble.txt).

Cause, checked in the source: the `pr_warn_ratelimited` is in kernel/trace/bpf_trace.c at tag v6.12 and absent at
v6.13. Commit b28573ebfabe "bpf: Remove bpf_probe_write_user() warning message" (Marco Elver, 2024) removed it: the
helper has users beyond experiments, and the warning "has offered no real benefit". Kernels from 6.13 on, ours
included, log nothing. bpfaudit now looks for the helper call in the instructions itself.

## 2. "The sequence of 8193 jumps is too complex"

The first version of bpfaudit's instruction scan looped over up to 4096 instructions (BPF_MAXINSNS), reading each with
`bpf_probe_read_user`. The verifier refused it with E2BIG ("Argument list too long"), after processing only 42,121
instructions, far under the one-million limit:

```
The sequence of 8193 jumps is too complex.
verification time 165997 usec
stack depth 176+0 max 0
processed 42121 insns (limit 1000000) max_states_per_insn 4 total_states 837 peak_states 837 mark_read 0
```

(results/raw/ch16-audit-first-try.txt, trimmed.) The verifier walks a bounded loop one iteration at a time, and each
branch whose outcome it can't know (`i >= cnt`, "is this a call instruction") leaves a pending state on its stack to
explore later. That stack is capped at 8,192 entries, a separate limit from the instruction count. Two unknown
branches per iteration times 4,096 iterations is one over. Scanning 2,048 instructions loads fine; longer programs
are scanned only in part.

The same failed run also showed a bug in our script: audit.sh waited for bpfaudit's "watching" line forever, holding
the VM lock, because bpfaudit had exited with the verifier error. It now gives up when the loader dies.

## 3. Root can't detach an LSM link, but can kill its loader

`bpftool link detach id 95` on bpfaudit's LSM link: `Error: failed link detach: Operation not supported`. `pkill -9
bpfaudit` worked, and the next program load (bpftrace on CPU 0) appears nowhere: the program and its link went away
with the last file descriptor (results/raw/ch16-audit.txt).
