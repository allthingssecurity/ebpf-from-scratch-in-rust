# War stories, chapter 3

## 1. The run script waited forever (job numbers)

The first `code/ch03-machine/run.sh` started sockfilter inside a shell function, then two tcpdumps, then shop-load,
and waited for "job 3" thinking that was shop-load. In dash, job 1 was sockfilter, 2 and 3 the tcpdumps, 4 shop-load,
so `wait %3` waited for a tcpdump that only stops on SIGINT. The script hung holding the VM lock (two other writers
queued behind it) until I sent SIGINT to that tcpdump by hand. Fix: `load=$!` and `wait $load`. The 443 numbers in
results/raw/ch03-live-443.txt are from that run and are unaffected: the curl loop had finished inside both captures'
windows; the unfiltered capture just ran about a minute longer.

## 2. Our interpreter was 100 times slower than the kernel, and most of it was one line

First benchmark (results/raw/ch03-vm-first.txt), one kept packet run 1,000,000 times on ebpf1 (e2-medium):
kernel (JIT, BPF_PROG_TEST_RUN duration) 28 to 32 ns per run; our interpreter 2,852 to 3,259 ns per run.

Cause: the fetch line was `prog.get(pc).ok_or(format!("pc {pc}: off the end"))?`. `ok_or` takes its argument by
value, so the `format!` ran, and allocated a String, on every instruction (30 per packet), only to be thrown away.
Changed to an explicit `let Some(&i) = prog.get(pc) else { return Err(format!(...)) };`. Result after the fix:
results/raw/ch03-vm.txt.

## 3. tcpdump sees every loopback packet twice

During the live run, `tcpdump -i lo 'tcp port 443'` reported "877 packets captured, 1754 packets received by filter":
exactly two each. tcpdump's socket listens to all protocols (ETH_P_ALL), which on lo gets both the outgoing and the
incoming copy of each packet; libpcap throws the outgoing copy away on loopback. Our socket is bound to ETH_P_IP only,
which the kernel feeds from the receive side, and counted 877, the same as tcpdump. An earlier version of sockfilter
counted packets by direction (sll_pkttype) and saw 0 outgoing packets in a 4-second test (not saved), which is why
the direction column was removed.
