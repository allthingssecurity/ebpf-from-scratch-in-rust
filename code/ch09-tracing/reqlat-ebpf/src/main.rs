// Per-request latency of the shop, from uprobes on its own functions.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_smp_processor_id, bpf_ktime_get_ns,
        generated::bpf_get_attach_cookie,
    },
    macros::{map, uprobe, uretprobe},
    maps::{HashMap, RingBuf},
    programs::{ProbeContext, RetProbeContext},
    EbpfContext,
};

// One request in flight on one thread. endpoint 0: none seen (/health).
#[repr(C)]
#[derive(Clone, Copy)]
struct Req {
    start: u64,
    inner_start: u64,
    inner_ns: u64,
    endpoint: u64,
}

// What user space gets per request. Same layout in reqlat/src/main.rs.
#[repr(C)]
struct Event {
    endpoint: u32,
    cpu: u32,
    total_ns: u64,
    inner_ns: u64,
}

#[map] // key: thread id. A worker thread serves one request at a time.
static REQS: HashMap<u32, Req> = HashMap::with_max_entries(1024, 0);
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

fn tid() -> u32 {
    bpf_get_current_pid_tgid() as u32
}

fn now() -> u64 {
    unsafe { bpf_ktime_get_ns() }
}

// handle(): the whole request, including the wait for the database lock.
#[uprobe]
pub fn handle_enter(_ctx: ProbeContext) -> u32 {
    let r = Req { start: now(), inner_start: 0, inner_ns: 0, endpoint: 0 };
    let _ = REQS.insert(&tid(), &r, 0);
    0
}

// products(), search(), add_to_cart(), checkout(): the loader attaches
// this one program to all four and gives each a cookie, 1 to 4.
#[uprobe]
pub fn endpoint_enter(ctx: ProbeContext) -> u32 {
    if let Some(r) = REQS.get_ptr_mut(&tid()) {
        unsafe {
            (*r).endpoint = bpf_get_attach_cookie(ctx.as_ptr());
            (*r).inner_start = now();
        }
    }
    0
}

#[uretprobe]
pub fn endpoint_exit(_ctx: RetProbeContext) -> u32 {
    if let Some(r) = REQS.get_ptr_mut(&tid()) {
        unsafe { (*r).inner_ns = now() - (*r).inner_start };
    }
    0
}

#[uretprobe]
pub fn handle_exit(_ctx: RetProbeContext) -> u32 {
    let tid = tid();
    if let Some(r) = unsafe { REQS.get(&tid) } {
        if r.endpoint != 0 {
            let e = Event {
                endpoint: r.endpoint as u32,
                cpu: unsafe { bpf_get_smp_processor_id() },
                total_ns: now() - r.start,
                inner_ns: r.inner_ns,
            };
            let _ = EVENTS.output(&e, 0);
        }
    }
    let _ = REQS.remove(&tid);
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
