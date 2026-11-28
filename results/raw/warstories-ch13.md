# War stories, chapter 13

## 1. The first injected fsync error killed the whole shop, not one order

First run of fsync-test.sh at 20 per 1000 (results/raw/ch13-fsync-first.txt):
the first failed fdatasync hit `add_to_cart`, whose `.unwrap()` panicked
while the thread held the database mutex. The mutex was poisoned; the other
seven workers panicked on `db.lock().unwrap()` (PoisonError), and main's
`w.join().unwrap()` panicked too: exit status 101. One I/O error took out
every endpoint, including the read-only ones.

## 2. After the crash the injector stopped injecting

Same run: fsyncfail counted only 49 fdatasync calls in 20 s (5,484 in the
baseline). It matched the service's own cgroup id, and the restarted
service was not in that cgroup any more. `systemctl restart` gives
shop-backend.service a new cgroup directory with a new inode (10066 ->
11190, results/raw/ch13-cgroup-id.txt). A SIGSEGV crash with an automatic
restart kept the old id (10066) in the same test, so which path the failed
run took is inferred from the injector's count, not observed. Fix: target the slice (shop.slice, which outlives the service) and
check the caller's ancestors with bpf_get_current_ancestor_cgroup_id.

## 3. With the injector following the restarts, systemd gave up

With the slice as target, every run crashed the backend five times and then
systemd's start limit left it `failed` for the rest of the run
(results/raw/ch13-fsync-default-1.txt, -23.txt). The load generator then
saw ~2,100 fast 502s per second from nginx, which is why the "req/s"
column looks better than the baseline. Charged-but-no-order: 4, 3, 0 in
three runs (the payment call succeeded, then the INSERT failed or the
thread found the mutex poisoned).

## 4. Aya: no field access to the __sk_buff

`ctx.skb.skb` (to write tstamp) failed: `error[E0616]: field skb of struct
SkBuff is private`. aya-ebpf 0.3 has no tstamp accessor; the context
pointer itself is the `__sk_buff`: `ctx.as_ptr() as *mut __sk_buff`
(EbpfContext trait).

## 5. aya 0.16 map inserts take references

`HashMap::insert(&K, &V, flags)` and `LpmTrie::insert(&Key<K>, &V, flags)`;
passing values fails with E0308 (same family as ch09's Array::set).

## 6. bpf_override_return has no safe wrapper in aya-ebpf 0.3

It is only the generated binding,
`aya_ebpf::helpers::bpf_override_return(regs: *mut pt_regs, rc: u64)`,
called with `ctx.regs` (a public field of ProbeContext).
