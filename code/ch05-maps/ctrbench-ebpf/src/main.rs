// Three ways to count the same event from two CPUs at once: a plain
// read-add-write, an atomic add, and one counter per CPU. Attached to a
// kprobe on getppid(), which our load generator calls in a tight loop.
#![no_std]
#![no_main]
// Rust's AtomicU64 has no fetch_add on this target (atomic-check.sh), so
// the atomic counter calls the compiler intrinsic underneath it.
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    helpers::bpf_get_current_pid_tgid,
    macros::{kprobe, map},
    maps::{Array, PerCpuArray},
    programs::ProbeContext,
    Global,
};
use core::intrinsics::{atomic_xadd, AtomicOrdering::Relaxed};

// The loader writes its own process id here before loading, so we count
// only its calls and not every getppid() on the machine.
#[no_mangle]
static TGID: Global<u32> = Global::new(0);

// One u64 that both CPUs update.
#[map]
static SHARED: Array<u64> = Array::with_max_entries(1, 0);

// One u64 per CPU; user space adds them up.
#[map]
static PERCPU: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn ours() -> bool {
    (bpf_get_current_pid_tgid() >> 32) as u32 == TGID.load()
}

#[kprobe]
pub fn count_plain(_ctx: ProbeContext) -> u32 {
    if ours() {
        if let Some(n) = SHARED.get_ptr_mut(0) {
            // load, add, store: the other CPU can store in between.
            unsafe { *n += 1 }
        }
    }
    0
}

#[kprobe]
pub fn count_atomic(_ctx: ProbeContext) -> u32 {
    if ours() {
        if let Some(n) = SHARED.get_ptr_mut(0) {
            // One instruction, BPF_ATOMIC | BPF_ADD: a locked add on x86.
            unsafe { atomic_xadd::<u64, u64, { Relaxed }>(n, 1) };
        }
    }
    0
}

#[kprobe]
pub fn count_percpu(_ctx: ProbeContext) -> u32 {
    if ours() {
        if let Some(n) = PERCPU.get_ptr_mut(0) {
            // Only this CPU ever writes this slot, so a plain add is safe.
            unsafe { *n += 1 }
        }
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
