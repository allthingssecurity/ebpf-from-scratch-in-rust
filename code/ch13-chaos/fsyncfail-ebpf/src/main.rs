// Makes fsync() and fdatasync() fail with an error, for one cgroup only,
// on a chosen fraction of calls.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_ancestor_cgroup_id, bpf_get_current_cgroup_id,
        bpf_get_prandom_u32, bpf_override_return,
    },
    macros::{kprobe, map},
    maps::{Array, PerCpuArray},
    programs::ProbeContext,
};

// Set by the loader: [0] cgroup id (a slice: see in_cgroup), [1] failure
// rate in calls per 1000, [2] the errno to return (5 is EIO).
#[map]
static CONFIG: Array<u64> = Array::with_max_entries(3, 0);

// Per syscall (0 fsync, 1 fdatasync): [2n] calls seen, [2n+1] calls failed.
#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(4, 0);

#[kprobe]
pub fn fail_fsync(ctx: ProbeContext) -> u32 {
    maybe_fail(&ctx, 0)
}

#[kprobe]
pub fn fail_fdatasync(ctx: ProbeContext) -> u32 {
    maybe_fail(&ctx, 1)
}

#[inline(always)]
fn maybe_fail(ctx: &ProbeContext, which: u32) -> u32 {
    let (Some(&cgroup), Some(&rate), Some(&errno)) =
        (CONFIG.get(0), CONFIG.get(1), CONFIG.get(2))
    else {
        return 0;
    };
    // Only threads in the cgroup or below it. Everything else on the
    // machine goes through untouched.
    if !in_cgroup(cgroup) {
        return 0;
    }
    bump(2 * which);
    if (unsafe { bpf_get_prandom_u32() } % 1000) as u64 >= rate {
        return 0;
    }
    bump(2 * which + 1);
    // The kernel skips the syscall's body and returns -errno to the caller.
    // It accepts this only because __x64_sys_fsync is on the error
    // injection list; on any other function the program fails to attach.
    unsafe { bpf_override_return(ctx.regs, (-(errno as i64)) as u64) };
    0
}

// Matching the service's own cgroup is not enough: when the service
// crashes, systemd gives its next run a new cgroup with a new id. So we
// target the slice above it and look up the calling thread's ancestors.
#[inline(always)]
fn in_cgroup(target: u64) -> bool {
    if unsafe { bpf_get_current_cgroup_id() } == target {
        return true;
    }
    for level in 1..8 {
        if unsafe { bpf_get_current_ancestor_cgroup_id(level) } == target {
            return true;
        }
    }
    false
}

#[inline(always)]
fn bump(i: u32) {
    if let Some(n) = STATS.get_ptr_mut(i) {
        unsafe { *n += 1 };
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// bpf_override_return is one of the helpers only GPL programs may call.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
