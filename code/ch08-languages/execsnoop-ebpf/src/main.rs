// Runs in the kernel after every successful exec and sends the new program's
// pid, name and path to user space through a ring buffer.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid,
              bpf_probe_read_kernel_str_bytes},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
    EbpfContext,
};
use execsnoop_common::Event;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

// Offset of the __data_loc filename field, from
// /sys/kernel/tracing/events/sched/sched_process_exec/format
const FILENAME_LOC: usize = 8;

#[tracepoint]
pub fn handle_exec(ctx: TracePointContext) -> u32 {
    let Some(mut slot) = EVENTS.reserve::<Event>(0) else { return 0 };
    let e = unsafe { &mut *slot.as_mut_ptr() };
    e.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    e.comm = bpf_get_current_comm().unwrap_or([0; 16]);
    // A __data_loc field holds the string's offset in its low 16 bits.
    let loc: u32 = unsafe { ctx.read_at(FILENAME_LOC) }.unwrap_or(0);
    let off = (loc & 0xFFFF) as usize;
    let src = unsafe { (ctx.as_ptr() as *const u8).add(off) };
    if unsafe { bpf_probe_read_kernel_str_bytes(src, &mut e.filename) }
        .is_err()
    {
        e.filename[0] = 0;
    }
    slot.submit(0);
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
