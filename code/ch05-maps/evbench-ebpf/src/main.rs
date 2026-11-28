// Sends one 64-byte event per getppid() call made by the loader's process,
// either through a ring buffer or through a perf event array.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_smp_processor_id, bpf_ktime_get_ns,
    },
    macros::{kprobe, map},
    maps::{PerCpuArray, PerfEventArray, RingBuf},
    programs::ProbeContext,
    Global,
};

#[repr(C)]
pub struct Event {
    pid_tgid: u64,
    ns: u64,
    cpu: u32,
    seq: u32,
    pad: [u8; 40],
}

#[no_mangle]
static TGID: Global<u32> = Global::new(0);

// One buffer for all CPUs; its size is set by the loader.
#[map]
static RING: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

// One perf buffer per CPU, created by the loader.
#[map]
static PERF: PerfEventArray<Event> = PerfEventArray::new(0);

// Slot 0: events attempted. Slot 1: ring buffer reservations that failed.
#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

#[inline(always)]
fn ours() -> bool {
    (bpf_get_current_pid_tgid() >> 32) as u32 == TGID.load()
}

#[inline(always)]
fn bump(i: u32) -> u64 {
    match STATS.get_ptr_mut(i) {
        Some(n) => unsafe {
            *n += 1;
            *n
        },
        None => 0,
    }
}

#[inline(always)]
fn event(seq: u64) -> Event {
    Event {
        pid_tgid: bpf_get_current_pid_tgid(),
        ns: unsafe { bpf_ktime_get_ns() },
        cpu: unsafe { bpf_get_smp_processor_id() },
        seq: seq as u32,
        pad: [0; 40],
    }
}

#[kprobe]
pub fn to_ring(_ctx: ProbeContext) -> u32 {
    if !ours() {
        return 0;
    }
    let seq = bump(0);
    match RING.reserve::<Event>(0) {
        Some(mut slot) => {
            slot.write(event(seq));
            slot.submit(0);
        }
        // Full: the program knows at once and can count it.
        None => {
            bump(1);
        }
    }
    0
}

#[kprobe]
pub fn to_perf(ctx: ProbeContext) -> u32 {
    if !ours() {
        return 0;
    }
    let seq = bump(0);
    // If this CPU's buffer is full the kernel drops the event and later
    // tells the reader how many it lost; the program isn't told.
    PERF.output(&ctx, &event(seq), 0);
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
