// A sampling profiler: on every tick of a per-CPU clock, record which
// kernel and user stacks were running, and count each combination.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::BPF_F_USER_STACK,
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::{map, perf_event},
    maps::{PerCpuHashMap, StackTrace},
    programs::{tracing::StackIdContext, PerfEventContext},
};

// One kind of sample. Same layout in cpuprof/src/main.rs.
#[repr(C)]
#[derive(Clone, Copy)]
struct Key {
    pid: u32,
    kstack: i32, // -1: no kernel stack (the CPU was in user mode)
    ustack: i32, // -1: no user stack (a kernel thread)
    _pad: u32,
    comm: [u8; 16],
}

#[map] // stack id -> up to 127 return addresses, filled by the kernel
static STACKS: StackTrace = StackTrace::with_max_entries(16384, 0);
#[map] // per CPU, so two CPUs never add to the same counter
static COUNTS: PerCpuHashMap<Key, u64> =
    PerCpuHashMap::with_max_entries(16384, 0);

#[perf_event]
pub fn sample(ctx: PerfEventContext) -> u32 {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if pid == 0 {
        return 0; // the idle task: this CPU had nothing to do
    }
    let key = Key {
        pid,
        kstack: ctx.get_stackid(&STACKS, 0).map_or(-1, |id| id as i32),
        ustack: ctx
            .get_stackid(&STACKS, BPF_F_USER_STACK as u64)
            .map_or(-1, |id| id as i32),
        _pad: 0,
        comm: bpf_get_current_comm().unwrap_or([0; 16]),
    };
    match COUNTS.get_ptr_mut(&key) {
        Some(n) => unsafe { *n += 1 },
        None => {
            let _ = COUNTS.insert(&key, &1, 0);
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
