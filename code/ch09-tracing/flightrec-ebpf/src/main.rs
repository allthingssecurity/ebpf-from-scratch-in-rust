// A flight recorder: the last few thousand events per CPU stay in the
// kernel, in a ring that overwrites itself. Only a latency histogram is
// read every second; the ring is read when that histogram looks bad.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_ktime_get_ns,
        generated::bpf_get_attach_cookie,
    },
    macros::{kprobe, kretprobe, map, tracepoint, uprobe, uretprobe},
    maps::{Array, HashMap, PerCpuArray},
    programs::{ProbeContext, RetProbeContext, TracePointContext},
    EbpfContext,
};

const SLOTS: u32 = 8192; // per CPU; about 40 s of the shop at 4 customers
const REQ: u16 = 1;
const FSYNC: u16 = 2;
const EXEC: u16 = 3;

// One event. Same layout in flightrec/src/main.rs.
#[repr(C)]
#[derive(Clone, Copy)]
struct Rec {
    ts: u64,
    dur_ns: u64,
    tid: u32,
    kind: u16,
    endpoint: u16,
    comm: [u8; 16],
}

#[map]
static RING: PerCpuArray<Rec> = PerCpuArray::with_max_entries(SLOTS, 0);
#[map] // per CPU: how many events were ever written; slot = head % SLOTS
static HEAD: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);
#[map] // request latency, log2(us) buckets, never reset
static LAT: PerCpuArray<u64> = PerCpuArray::with_max_entries(32, 0);
#[map] // user space sets this to 1 while it reads the ring
static PAUSED: Array<u32> = Array::with_max_entries(1, 0);
#[map] // thread id -> (request start, endpoint)
static REQS: HashMap<u32, (u64, u64)> = HashMap::with_max_entries(1024, 0);
#[map] // thread id -> fsync start
static FSYNCS: HashMap<u32, u64> = HashMap::with_max_entries(4096, 0);

fn tid() -> u32 {
    bpf_get_current_pid_tgid() as u32
}

fn now() -> u64 {
    unsafe { bpf_ktime_get_ns() }
}

fn record(kind: u16, dur_ns: u64, endpoint: u16) {
    if PAUSED.get(0).is_some_and(|p| *p != 0) {
        return;
    }
    let Some(head) = HEAD.get_ptr_mut(0) else { return };
    // This CPU's copy of the ring: no other CPU writes to it. A uprobe
    // program can be preempted by another on the same CPU; the worst case
    // is one overwritten event, which a flight recorder can afford.
    unsafe {
        if let Some(slot) = RING.get_ptr_mut((*head % SLOTS as u64) as u32) {
            *slot = Rec {
                ts: now(),
                dur_ns,
                tid: tid(),
                kind,
                endpoint,
                comm: bpf_get_current_comm().unwrap_or([0; 16]),
            };
            *head += 1;
        }
    }
}

#[uprobe]
pub fn handle_enter(_ctx: ProbeContext) -> u32 {
    let _ = REQS.insert(&tid(), &(now(), 0), 0);
    0
}

#[uprobe] // attached to the four handlers with cookies 1 to 4
pub fn endpoint_enter(ctx: ProbeContext) -> u32 {
    if let Some(r) = REQS.get_ptr_mut(&tid()) {
        unsafe { (*r).1 = bpf_get_attach_cookie(ctx.as_ptr()) };
    }
    0
}

#[uretprobe]
pub fn handle_exit(_ctx: RetProbeContext) -> u32 {
    let tid = tid();
    let Some(&(t0, ep)) = (unsafe { REQS.get(&tid) }) else { return 0 };
    let _ = REQS.remove(&tid);
    if ep == 0 {
        return 0;
    }
    let ns = now() - t0;
    let b = (63 - ((ns / 1000) | 1).leading_zeros()).min(31);
    if let Some(n) = LAT.get_ptr_mut(b) {
        unsafe { *n += 1 };
    }
    record(REQ, ns, ep as u16);
    0
}

#[kprobe]
pub fn fsync_enter(_ctx: ProbeContext) -> u32 {
    let _ = FSYNCS.insert(&tid(), &now(), 0);
    0
}

#[kretprobe]
pub fn fsync_exit(_ctx: RetProbeContext) -> u32 {
    let tid = tid();
    let Some(&t0) = (unsafe { FSYNCS.get(&tid) }) else { return 0 };
    let _ = FSYNCS.remove(&tid);
    record(FSYNC, now() - t0, 0);
    0
}

#[tracepoint]
pub fn exec(_ctx: TracePointContext) -> u32 {
    record(EXEC, 0, 0);
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
