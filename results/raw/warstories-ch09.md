# War stories, chapter 9

## 1. No uprobe target for the shop's handlers: rustc inlined them

Plan: uprobes on `shop_backend::products`, `search`, `add_to_cart`, `checkout`.
`bpftrace -l 'uprobe:/usr/local/bin/shop-backend:_RNvCs*_12shop_backend*'` on the
original binary listed only `main`, `score` (marked `#[inline(never)]`) and
`handle` (results/raw/ch09-list-probes-before.txt). Release builds inline small
functions that have one caller, so the handlers had no address of their own.
Fix: `#[inline(never)]` on `handle` and the four handlers in code/shop
(backwards compatible; the shop was rebuilt with install.sh). After the change
`nm` shows all of them.

## 2. Rust v0 mangling: no "shop_backend::checkout" symbol to name

rustc 1.100 emits v0-mangled names, e.g. `_RNvCsflFvVT72Y2Q_12shop_backend5score`
(`nm -C` demangles them; `bpftrace -l` 0.20 shows them raw). Aya attaches by
exact symbol name, so the loaders search the ELF symbol table for a name that
starts with `_RNvCs` and ends with `_12shop_backend8checkout`. bpftrace scripts
use a wildcard for the crate hash.

## 3. rusqlite never calls sqlite3_prepare_v2

bpftrace counting calls into libsqlite3 during 5 s of load:
sqlite3_prepare_v3 342, sqlite3_reset 339, sqlite3_finalize 1017,
sqlite3_step 424692, sqlite3_prepare_v2 0 (not listed). rusqlite 0.41.1 calls
`ffi::sqlite3_prepare_v3` (src/inner_connection.rs lines 198, 220). A slow-query
log hooked on _v2 would have printed nothing at all, with no error.
The step count is the other surprise: /search reads all 5,000 products, one
sqlite3_step per row, ~85,000 calls per second at 4 customers.

## 4. /products is slow because of TCP, not the database lock

Baseline: /products p50 44 ms, /search 18 ms, although products() runs in
0.12 ms. reqlat showed /products at 6 ms inside handle() and 46 ms at the
client: 40 ms spent outside the backend's code. curl straight to :8080 took
0.53 ms, through nginx 41 ms (results/raw/ch09-gap.txt). bpftrace on
tcp_sendmsg plus tcpdump on lo (results/raw/ch09-gap-trace.txt): the backend
sends the 135-byte header, nginx delays its ACK by 40 ms, and Nagle holds the
992-byte body until that ACK arrives. tiny_http writes through a 1024-byte
BufWriter (tiny_http-0.12.0/src/client.rs:63): /search's 425-byte body fits
with the header in one write, /products' 992 bytes do not. The first request
on a new upstream connection was fast (quick-ACK mode), the rest 41 ms.

## 5. aya 0.16 Array::set takes the value by reference

`paused.set(0, 1, 0)` failed with E0308; aya 0.16's `Array::set(index, &V,
flags)` wants `&1`. Small, but every Aya version moves a few signatures.

## 6. fsynclat counted 0 fsyncs: vfs_fsync_range is inlined

First full run: `shop-backend: 0 fsyncs`, `everything else: 0 fsyncs`, quiet and
with the backup job (results/raw/ch09-fsynclat-vfs_fsync_range-zero.txt). The
kprobe attached without error. fsync-path.sh counted calls during 5 s of load
plus the backup job (results/raw/ch09-fsync-path.txt): do_fsync 416 from
shop-backend (all via __x64_sys_fdatasync) and 33 from dd (via
__x64_sys_fsync), ext4_sync_file the same, vfs_fsync and vfs_fsync_range 0.
Both are global symbols in /proc/kallsyms, but the compiler inlined them into
do_fsync; the out-of-line copies serve other callers. Chapter 2's writer found
the same (warstories-ch02.md, 5). Fix: attach to do_fsync. Lesson: a kprobe
that attaches is not a kprobe that fires; count before you measure.

## 7. BCC 0.29 can't compile its tools on kernel 7.0

`biolatency-bpfcc` and `runqlat-bpfcc` (Ubuntu 24.04's bpfcc-tools
0.29.1+ds-1ubuntu7) fail at start: BCC compiles its C against the running
kernel's headers, and the 7.0 headers trip it: `include/linux/fs.h:2434:15:
error: static assertion failed due to requirement 'sizeof(struct filename) %
64 == 0'` (both tools), and for runqlat also `no member named 'ns_id' in
'struct ns_common'`. The clang inside BCC 0.29 and the 7.0 headers disagree.
We use bpftrace versions of the two tools instead (bt/biolatency.bt,
bt/runqlat.bt). bpftrace and our CO-RE-free Aya tools don't parse kernel
headers at run time, so they don't have this failure mode.

## 8. A slow-query log that slows the query it logs

sqlslow's quiet summary says `SELECT id, name FROM products` spends 37.86 ms
in sqlite3_step per run (5,001 steps), while reqlat measured the whole
search() handler, scoring included, at 10.91 ms p50 without sqlslow attached.
The uprobe and uretprobe on every sqlite3_step are the difference.

## 9. The flight recorder's first dump was mostly SSH logins

The first dump's oldest seconds were full of execs we didn't start:
run-parts, 00-header, 50-landscape-sy, update-motd-fsc, ... (Ubuntu's
update-motd scripts, run by sshd when another writer logged in). A flight
recorder records the whole machine; the dump needs filtering to be read.
