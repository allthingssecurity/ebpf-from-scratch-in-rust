// The obvious way to count from two CPUs in Rust: an AtomicU64. Built by
// atomic-check.sh for three BPF CPU versions to see which accept it.
#![no_std]
#![no_main]

use aya_ebpf::{macros::{kprobe, map}, maps::Array, programs::ProbeContext};
use core::sync::atomic::{AtomicU64, Ordering};

#[map]
static SHARED: Array<u64> = Array::with_max_entries(1, 0);

#[kprobe]
pub fn count_atomic(_ctx: ProbeContext) -> u32 {
    if let Some(n) = SHARED.get_ptr_mut(0) {
        let n = unsafe { AtomicU64::from_ptr(n) };
        n.fetch_add(1, Ordering::Relaxed);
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
