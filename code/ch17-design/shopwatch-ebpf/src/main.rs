// shopwatch's kernel half: the book's programs in one object, plus the
// accounting that charges CPU time and bytes to the request a thread of
// the shop's backend is serving.
#![no_std]
#![no_main]

mod offsets;

use aya_ebpf::{
    helpers::{
        bpf_d_path, bpf_get_current_cgroup_id, bpf_get_current_comm,
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        generated::bpf_get_attach_cookie,
    },
    macros::{
        cgroup_skb, kprobe, kretprobe, lsm, map, tracepoint, uprobe,
        uretprobe,
    },
    maps::{
        lpm_trie::Key, HashMap, LpmTrie, LruPerCpuHashMap, PerCpuArray,
        RingBuf,
    },
    programs::{
        LsmContext, ProbeContext, RetProbeContext, SkBuffContext,
        TracePointContext,
    },
    EbpfContext,
};
use offsets::FILE_F_PATH;
use shopwatch_common::*;

// Counters and tables are pinned in /sys/fs/bpf/shopwatch, so a restart
// of the agent (an upgrade) keeps them. Per-thread scratch state is not.
#[map]
static HITS: PerCpuArray<u64> = PerCpuArray::pinned(HOOKS.len() as u32, 0);
#[map]
static COST: PerCpuArray<Cost> = PerCpuArray::pinned(ROWS, 0);
#[map]
static EXECS: LruPerCpuHashMap<[u8; 16], u64> =
    LruPerCpuHashMap::pinned(1024, 0);
#[map] // [0..32): the shop's cgroup, [32..64): everyone else
static FSYNC_HIST: PerCpuArray<u64> = PerCpuArray::pinned(64, 0);
#[map]
static CLIENTS: LruPerCpuHashMap<u32, Client> =
    LruPerCpuHashMap::pinned(1024, 0);
#[map]
static BLOCKLIST: LpmTrie<u32, u8> = LpmTrie::pinned(1024, 0);
#[map] // exact paths, NUL included; value unused
static HONEY: LpmTrie<[u8; PATH_LEN], u8> = LpmTrie::pinned(64, 0);

#[map]
static ALERTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);
#[map] // thread id -> the request it is serving
static CUR: HashMap<u32, Cur> = HashMap::with_max_entries(1024, 0);
#[map] // thread id -> when its fsync started
static FSYNC_START: HashMap<u32, u64> = HashMap::with_max_entries(1024, 0);
#[map] // room for one path: too big for the 512-byte stack
static SCRATCH: PerCpuArray<Key<[u8; PATH_LEN]>> =
    PerCpuArray::with_max_entries(1, 0);

// The shop's cgroup id, set by the loader before the program loads.
#[no_mangle]
static SHOP_CGROUP: u64 = 0;

// The bill of the request a thread is serving. It is paid into COST when
// the request ends, so the work done before the handler is known (reading
// the URL) lands on the right endpoint.
#[repr(C)]
#[derive(Clone, Copy)]
struct Cur {
    row: u64,   // 0 until a handler runs, then 1 to 4
    start: u64, // handle() entry
    since: u64, // when it last got the CPU; 0 while off the CPU
    bill: Cost,
}

#[inline(always)]
fn hit(hook: u32) {
    if let Some(n) = HITS.get_ptr_mut(hook) {
        unsafe { *n += 1 } // this CPU's slot: no other CPU writes it
    }
}

#[inline(always)]
fn now() -> u64 {
    unsafe { bpf_ktime_get_ns() }
}

#[inline(always)]
fn tid() -> u32 {
    bpf_get_current_pid_tgid() as u32
}

#[inline(always)]
fn row(r: u32) -> Option<&'static mut Cost> {
    COST.get_ptr_mut(r).map(|p| unsafe { &mut *p })
}

// The bill bytes should go on: the current request's, or row NONE.
#[inline(always)]
fn bill() -> Option<&'static mut Cost> {
    match CUR.get_ptr_mut(&tid()) {
        Some(c) => Some(unsafe { &mut (*c).bill }),
        None => row(NONE),
    }
}

// ---- chapter 1: program starts per name --------------------------------

#[tracepoint]
pub fn exec(_ctx: TracePointContext) -> u32 {
    hit(0);
    let Ok(comm) = bpf_get_current_comm() else { return 0 };
    match EXECS.get_ptr_mut(&comm) {
        Some(n) => unsafe { *n += 1 },
        None => {
            let _ = EXECS.insert(&comm, &1, 0);
        }
    }
    0
}

// ---- chapter 9: fsync latency histogram ---------------------------------

#[kprobe]
pub fn fsync_enter(_ctx: ProbeContext) -> u32 {
    hit(1);
    let _ = FSYNC_START.insert(&tid(), &now(), 0);
    0
}

#[kretprobe]
pub fn fsync_exit(_ctx: RetProbeContext) -> u32 {
    let tid = tid();
    let Some(&t0) = (unsafe { FSYNC_START.get(&tid) }) else { return 0 };
    let _ = FSYNC_START.remove(&tid);
    let us = (now() - t0) / 1000;
    let b = (63 - (us | 1).leading_zeros()).min(31);
    let shop = unsafe { core::ptr::read_volatile(&SHOP_CGROUP) };
    let cg = unsafe { bpf_get_current_cgroup_id() };
    let who = if cg == shop { 0 } else { 1 };
    if let Some(n) = FSYNC_HIST.get_ptr_mut(who * 32 + b) {
        unsafe { *n += 1 };
    }
    0
}

// ---- new: what a request costs ------------------------------------------

// handle(): a request starts. "multi": attached with a uprobe_multi link,
// which needs no CAP_SYS_ADMIN (a perf-event uprobe does; section 17.6).
#[uprobe(multi)]
pub fn handle_enter(_ctx: ProbeContext) -> u32 {
    hit(2);
    let t = now();
    let c = Cur { row: 0, start: t, since: t, bill: Cost::default() };
    let _ = CUR.insert(&tid(), &c, 0);
    0
}

// products(), search(), add_to_cart(), checkout(): cookie 1 to 4.
#[uprobe(multi)]
pub fn handler_enter(ctx: ProbeContext) -> u32 {
    hit(3);
    if let Some(c) = CUR.get_ptr_mut(&tid()) {
        unsafe { (*c).row = bpf_get_attach_cookie(ctx.as_ptr()) };
    }
    0
}

// handle() returns after the response is written: pay the bill.
#[uretprobe(multi)]
pub fn handle_exit(_ctx: RetProbeContext) -> u32 {
    let tid = tid();
    let Some(c) = CUR.get_ptr_mut(&tid) else { return 0 };
    let c = unsafe { &mut *c };
    let t = now();
    if let Some(r) = row(c.row as u32) {
        r.requests += 1;
        r.latency_ns += t - c.start;
        r.cpu_ns += c.bill.cpu_ns + (t - c.since);
        r.disk_bytes += c.bill.disk_bytes;
        r.net_tx += c.bill.net_tx;
        r.net_rx += c.bill.net_rx;
    }
    let _ = CUR.remove(&tid);
    0
}

// Every context switch on the machine. Offsets from the tracepoint's
// format file: prev_pid at 24, next_pid at 56.
#[tracepoint]
pub fn switch(ctx: TracePointContext) -> u32 {
    hit(4);
    let t = now();
    let prev: u32 = unsafe { ctx.read_at(24) }.unwrap_or(0);
    let next: u32 = unsafe { ctx.read_at(56) }.unwrap_or(0);
    if let Some(c) = CUR.get_ptr_mut(&prev) {
        let c = unsafe { &mut *c };
        if c.since != 0 {
            c.bill.cpu_ns += t - c.since;
        }
        c.since = 0; // off the CPU: waiting costs no CPU
    }
    if let Some(c) = CUR.get_ptr_mut(&next) {
        unsafe { (*c).since = t };
    }
    0
}

// A bio is queued in the context of the thread that submitted it.
// nr_sector (offset 24) counts 512-byte sectors.
#[tracepoint]
pub fn bio(ctx: TracePointContext) -> u32 {
    hit(5);
    let sectors: u32 = unsafe { ctx.read_at(24) }.unwrap_or(0);
    if let Some(b) = bill() {
        b.disk_bytes += sectors as u64 * 512;
    }
    0
}

// tcp_sendmsg(sk, msg, size)
#[kprobe]
pub fn tcp_send(ctx: ProbeContext) -> u32 {
    hit(6);
    let size: u64 = ctx.arg(2).unwrap_or(0);
    if let Some(b) = bill() {
        b.net_tx += size;
    }
    0
}

// tcp_cleanup_rbuf(sk, copied): called after a read from a TCP socket.
#[kprobe]
pub fn tcp_recv(ctx: ProbeContext) -> u32 {
    hit(7);
    let copied: i32 = ctx.arg(1).unwrap_or(0);
    if copied > 0 {
        if let Some(b) = bill() {
            b.net_rx += copied as u64;
        }
    }
    0
}

// ---- chapter 5: clients of nginx, and a blocklist -----------------------

const PASS: i32 = 1;
const DROP: i32 = 0;

#[cgroup_skb(ingress)]
pub fn skb_in(ctx: SkBuffContext) -> i32 {
    hit(8);
    let Some((src, _, _, dport, flags)) = parse(&ctx) else { return PASS };
    if dport != 80 && dport != 443 {
        return PASS;
    }
    if BLOCKLIST.get(&Key::new(32, src)).is_some() {
        bump(src, |c| c.blocked += 1);
        return DROP;
    }
    if flags & 0x12 == 0x02 {
        bump(src, |c| c.requests += 1); // a SYN: a new connection
    }
    PASS
}

#[cgroup_skb(egress)]
pub fn skb_out(ctx: SkBuffContext) -> i32 {
    hit(9);
    if let Some((_, dst, sport, _, _)) = parse(&ctx) {
        if sport == 80 || sport == 443 {
            if let Some(c) = CLIENTS.get_ptr_mut(&dst) {
                unsafe { (*c).bytes_out += ctx.len() as u64 };
            }
        }
    }
    PASS
}

// IPv4 and TCP only: (src, dst, sport, dport, flags), addresses in
// network byte order. cgroup_skb sees the packet from the IP header on.
#[inline(always)]
fn parse(ctx: &SkBuffContext) -> Option<(u32, u32, u16, u16, u8)> {
    let ver_ihl: u8 = ctx.load(0).ok()?;
    if ver_ihl >> 4 != 4 || ctx.load::<u8>(9).ok()? != 6 {
        return None;
    }
    let l4 = ((ver_ihl & 0x0f) as usize) * 4;
    Some((
        ctx.load(12).ok()?,
        ctx.load(16).ok()?,
        u16::from_be(ctx.load(l4).ok()?),
        u16::from_be(ctx.load(l4 + 2).ok()?),
        ctx.load(l4 + 13).ok()?,
    ))
}

#[inline(always)]
fn bump(addr: u32, f: impl Fn(&mut Client)) {
    match CLIENTS.get_ptr_mut(&addr) {
        Some(c) => f(unsafe { &mut *c }),
        None => {
            let mut c = Client::default();
            f(&mut c);
            let _ = CLIENTS.insert(&addr, &c, 0);
        }
    }
}

// ---- chapter 14: honeytokens --------------------------------------------

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    hit(10);
    let retval: i32 = ctx.arg(1);
    if retval == 0 {
        honey(&ctx);
    }
    retval // report only; never refuse
}

#[inline(always)]
fn honey(ctx: &LsmContext) -> Option<()> {
    let file: *const u8 = ctx.arg(0);
    let key = unsafe { &mut *SCRATCH.get_ptr_mut(0)? };
    let n = unsafe {
        bpf_d_path(
            file.add(FILE_F_PATH) as *mut _,
            key.data.as_mut_ptr() as *mut _,
            PATH_LEN as u32,
        )
    };
    if n <= 0 {
        return None;
    }
    key.prefix_len = n as u32 * 8; // the path and its NUL
    HONEY.get(key)?;
    let mut entry = ALERTS.reserve::<Alert>(0)?;
    let a = unsafe { &mut *entry.as_mut_ptr() };
    a.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    a.uid = bpf_get_current_uid_gid() as u32;
    a.cgroup = unsafe { bpf_get_current_cgroup_id() };
    a.comm = bpf_get_current_comm().unwrap_or([0; 16]);
    a.path = key.data;
    entry.submit(0);
    Some(())
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// bpf_d_path and the LSM program type need a GPL-compatible licence.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
