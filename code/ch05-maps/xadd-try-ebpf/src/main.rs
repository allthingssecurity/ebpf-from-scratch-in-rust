// The atomic add again, but this time we keep the value it returns, which
// needs the fetching form of the instruction (BPF CPU v3 and later).
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{macros::{kprobe, map}, maps::Array, programs::ProbeContext};
use core::intrinsics::{atomic_xadd, AtomicOrdering::Relaxed};

#[map]
static SHARED: Array<u64> = Array::with_max_entries(2, 0);

#[kprobe]
pub fn count_fetch(_ctx: ProbeContext) -> u32 {
    if let (Some(n), Some(last)) = (SHARED.get_ptr_mut(0), SHARED.get_ptr_mut(1)) {
        unsafe { *last = atomic_xadd::<u64, u64, { Relaxed }>(n, 1) };
    }
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
