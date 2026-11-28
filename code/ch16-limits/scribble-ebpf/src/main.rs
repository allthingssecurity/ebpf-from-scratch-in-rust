// Overwrites the first bytes of a buffer in a user process's memory, to
// show what bpf_probe_write_user can do and that the kernel logs its use.
// The loader attaches it to one test process only.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_probe_write_user, macros::uprobe, programs::ProbeContext,
};

#[uprobe]
pub fn scribble(ctx: ProbeContext) -> u32 {
    // First argument of show(msg, len) in scribble-target.
    let Some(msg) = ctx.arg::<*mut [u8; 5]>(0) else { return 0 };
    let new: [u8; 5] = *b"eBPF!";
    let _ = unsafe { bpf_probe_write_user(msg, &new) };
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// bpf_probe_write_user is one of the helpers only GPL programs may call.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
