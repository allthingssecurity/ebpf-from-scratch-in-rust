// Reads current->tgid twice on every getppid(): once through bindings made
// from this kernel's BTF (7.0), once through bindings made from Ubuntu's
// 6.8 kernel. rustc emits no CO-RE relocations, so each read uses the
// offset its bindings had when we compiled.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_task, bpf_probe_read_kernel,
    },
    macros::{kprobe, map},
    maps::PerCpuArray,
    programs::ProbeContext,
};
use core::ptr::addr_of;

// Made with aya-tool, see gen-bindings.sh.
#[allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]
#[allow(dead_code)]
mod k70 {
    include!("vmlinux_70.rs");
}
#[allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]
#[allow(dead_code)]
mod k68 {
    include!("vmlinux_68.rs");
}

// [0] 7.0 bindings right, [1] wrong, [2] 6.8 bindings right, [3] wrong.
#[map]
static RESULTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);

#[kprobe]
pub fn tgid_70(_ctx: ProbeContext) -> u32 {
    let task = unsafe { bpf_get_current_task() } as *const k70::task_struct;
    let tgid = unsafe { bpf_probe_read_kernel(addr_of!((*task).tgid)) };
    record(0, tgid.unwrap_or(-1));
    0
}

#[kprobe]
pub fn tgid_68(_ctx: ProbeContext) -> u32 {
    let task = unsafe { bpf_get_current_task() } as *const k68::task_struct;
    let tgid = unsafe { bpf_probe_read_kernel(addr_of!((*task).tgid)) };
    record(2, tgid.unwrap_or(-1));
    0
}

// Compare with the tgid the kernel gives us through a stable helper.
#[inline(always)]
fn record(slot: u32, tgid: i32) {
    let truth = (bpf_get_current_pid_tgid() >> 32) as i32;
    let i = if tgid == truth { slot } else { slot + 1 };
    if let Some(n) = RESULTS.get_ptr_mut(i) {
        unsafe { *n += 1 }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
