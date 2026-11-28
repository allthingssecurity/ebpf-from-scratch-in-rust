# War stories, chapter 12

## 1. AllowMultiple makes the cgroup attach fail with EINVAL

What happened: the first egressguard attached both programs with `CgroupAttachMode::AllowMultiple`, because other
programs (systemd's) may sit on the same cgroup. The loader died at once (results/raw/ch12-first-try.txt):

```
Error: `bpf_link_create` failed

Caused by:
    Invalid argument (os error 22)
```

and the test script, which did not check, went on to show every "forbidden" request succeeding.

Cause, proved from the source: Aya 0.16.0 attaches cgroup programs with `bpf_link_create` on kernels from 5.7 on and
passes the mode as the link's flags (`mode.into()`, programs/cgroup_sock_addr.rs). The kernel's
`cgroup_bpf_link_attach()` (kernel/bpf/cgroup.c, v7.0, line 1484) accepts only
`BPF_F_ID | BPF_F_BEFORE | BPF_F_AFTER | BPF_F_PREORDER | BPF_F_LINK` and returns -EINVAL for anything else, then
attaches the link with `BPF_F_ALLOW_MULTI` itself (line 1505). So a link is always "allow multiple", and asking for
it explicitly is an error. Fix: `CgroupAttachMode::Single` (flags 0). guard-test.sh now stops if the loader didn't
print "attached".

## 2. `a || b` became pointer | pointer, and the verifier said no

What happened: with the attach fixed, the loader failed at load time (results/raw/ch12-second-try.txt). The end of
the verifier's log:

```
100: (85) call bpf_map_lookup_elem#1          ; R0=map_value_or_null(id=6,map=SERVED,ks=2,vs=1)
101: (bf) r6 = r0                     ; R0=map_value_or_null(id=6,map=SERVED,ks=2,vs=1) ...
...
110: (85) call bpf_map_lookup_elem#1          ; R0=map_value_or_null(id=9,map=ALLOWED,ks=8,vs=1)
111: (4f) r6 |= r0
R6 pointer |= pointer prohibited
```

The source was `let reply = loopback && SERVED.get(&sport).is_some(); if allowed(daddr, dport) || reply {...}`.
LLVM saw two lookups whose only use is "is either result non-null", did both lookups unconditionally, OR-ed the two
pointers and tested the result once. That is correct machine code and a fine optimisation on a CPU. The verifier
tracks each lookup result as "map value or null" and refuses arithmetic on pointers, so it rejected the program.
Fix: two separate `if` statements with an early return each; the compiler then keeps two branches. Same lesson as
chapter 4: safe Rust the verifier can't follow.

## 3. A `wait` that waited for the wrong thing

dscp-test.sh's first two runs counted almost nothing (9090: 7 and 8 packets during a load test with about 150
checkouts). The helper that runs tcpdump ended with a plain `wait`, which also waited for the dscpmark loader
started in the background earlier; the load test only began after the loader had exited and the program was gone.
The counts were those of the single test checkout. Fix: `wait $pid` for tcpdump only.
