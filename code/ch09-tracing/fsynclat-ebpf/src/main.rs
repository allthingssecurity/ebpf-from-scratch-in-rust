// How long fsync() and fdatasync() take, as a histogram built in the kernel.
// Only the 64 bucket counters ever cross to user space.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_ktime_get_ns,
    },
    macros::{kprobe, kretprobe, map},
    maps::{HashMap, PerCpuArray},
    programs::{ProbeContext, RetProbeContext},
};

const BUCKETS: u32 = 32;

// The shop's cgroup id, filled in by the loader before the program loads.
#[no_mangle]
static SHOP_CGROUP: u64 = 0;

#[map] // thread id -> when its fsync started
static START: HashMap<u32, u64> = HashMap::with_max_entries(4096, 0);
#[map] // [0..32): the shop, [32..64): everyone else; bucket = log2(us)
static HIST: PerCpuArray<u64> = PerCpuArray::with_max_entries(2 * BUCKETS, 0);

// fsync(2) and fdatasync(2) both call do_fsync(). Not vfs_fsync_range():
// the compiler inlined it into do_fsync, and kprobes don't see inlined
// copies (chapter 2 found the same).
#[kprobe]
pub fn fsync_enter(_ctx: ProbeContext) -> u32 {
    let tid = bpf_get_current_pid_tgid() as u32;
    let _ = START.insert(&tid, &unsafe { bpf_ktime_get_ns() }, 0);
    0
}

#[kretprobe]
pub fn fsync_exit(_ctx: RetProbeContext) -> u32 {
    let tid = bpf_get_current_pid_tgid() as u32;
    let Some(&t0) = (unsafe { START.get(&tid) }) else { return 0 };
    let _ = START.remove(&tid);
    let us = (unsafe { bpf_ktime_get_ns() } - t0) / 1000;
    // log2 without a loop: 63 - leading zeros, clamped to the last bucket.
    let b = (63 - (us | 1).leading_zeros()).min(BUCKETS - 1);
    let shop = unsafe { core::ptr::read_volatile(&SHOP_CGROUP) };
    let who =
        if unsafe { bpf_get_current_cgroup_id() } == shop { 0 } else { 1 };
    if let Some(n) = HIST.get_ptr_mut(who * BUCKETS + b) {
        unsafe { *n += 1 }; // per-CPU slot: no other CPU writes it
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
