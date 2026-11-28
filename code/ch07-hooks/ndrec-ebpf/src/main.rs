// Records what one process does that could make two runs differ: files it
// opens, connections, random bytes, sleeps, and clock reads.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::pt_regs,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_kernel,
        bpf_probe_read_user_buf, bpf_probe_read_user_str_bytes,
    },
    macros::{map, raw_tracepoint, uprobe, uretprobe},
    maps::{HashMap, RingBuf},
    programs::{ProbeContext, RawTracePointContext, RetProbeContext},
};
use ndrec_common::*;

#[map]
static RECORDS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);
// The command name we record (as the kernel keeps it: at most 15 bytes and a
// NUL); the loader fills it in before it starts the test.
#[map]
static TARGET: HashMap<[u8; 16], u8> = HashMap::with_max_entries(16, 0);
// A call in flight, keyed by thread id: what it was and its arguments.
#[map]
static PENDING: HashMap<u32, [u64; 4]> = HashMap::with_max_entries(1024, 0);

// The thread id if the current task is one we record.
fn ours() -> Option<u32> {
    let comm = bpf_get_current_comm().ok()?;
    unsafe { TARGET.get(&comm) }.map(|_| bpf_get_current_pid_tgid() as u32)
}

// raw_syscalls:sys_enter(struct pt_regs *regs, long id). Unlike the
// syscalls:sys_enter_* tracepoints, this one fires on every CPU here.
#[raw_tracepoint(tracepoint = "sys_enter")]
pub fn sys_enter(ctx: RawTracePointContext) -> u32 {
    let Some(tid) = ours() else { return 0 };
    let nr: u64 = ctx.arg(1);
    if !matches!(nr as u32, OPENAT | CONNECT | GETRANDOM
                 | CLOCK_GETTIME_SYSCALL | CLOCK_NANOSLEEP) {
        return 0;
    }
    let regs: *const pt_regs = ctx.arg(0);
    // Syscall arguments travel in rdi, rsi, rdx.
    let a = unsafe {
        [bpf_probe_read_kernel(&(*regs).rdi).unwrap_or(0),
         bpf_probe_read_kernel(&(*regs).rsi).unwrap_or(0),
         bpf_probe_read_kernel(&(*regs).rdx).unwrap_or(0)]
    };
    let _ = PENDING.insert(&tid, &[nr, a[0], a[1], a[2]], 0);
    0
}

// raw_syscalls:sys_exit(struct pt_regs *regs, long ret)
#[raw_tracepoint(tracepoint = "sys_exit")]
pub fn sys_exit(ctx: RawTracePointContext) -> u32 {
    let Some(tid) = ours() else { return 0 };
    let Some(&[nr, a0, a1, a2]) = (unsafe { PENDING.get(&tid) }) else {
        return 0;
    };
    let _ = PENDING.remove(&tid);
    let ret: i64 = ctx.arg(1);
    let Some(mut slot) = RECORDS.reserve::<Record>(0) else { return 0 };
    let r = unsafe { &mut *slot.as_mut_ptr() };
    r.what = nr as u32;
    r.tid = tid;
    r.ret = ret;
    r.arg = a2;
    r.data = [0; 64];
    // Read the user memory the call used: a path, an address, the bytes.
    let _ = unsafe {
        match nr as u32 {
            OPENAT => {
                bpf_probe_read_user_str_bytes(a1 as *const u8, &mut r.data)
                    .map(|_| ())
            }
            CONNECT => {
                bpf_probe_read_user_buf(a1 as *const u8, &mut r.data[..16])
            }
            GETRANDOM => {
                bpf_probe_read_user_buf(a0 as *const u8, &mut r.data[..16])
            }
            CLOCK_NANOSLEEP => {
                bpf_probe_read_user_buf(a2 as *const u8, &mut r.data[..16])
            }
            _ => Ok(()),
        }
    };
    if nr as u32 == GETRANDOM {
        r.arg = a1; // bytes asked for
    }
    slot.submit(0);
    0
}

// int clock_gettime(clockid_t clk, struct timespec *tp), in libc. The work
// happens in the vDSO, in user space, so no syscall hook ever sees it.
#[uprobe]
pub fn clock_enter(ctx: ProbeContext) -> u32 {
    let Some(tid) = ours() else { return 0 };
    let (Some(clk), Some(tp)) = (ctx.arg::<u64>(0), ctx.arg::<u64>(1)) else {
        return 0;
    };
    let _ = PENDING.insert(&tid, &[CLOCK_GETTIME_LIBC as u64, clk, tp, 0], 0);
    0
}

#[uretprobe]
pub fn clock_exit(ctx: RetProbeContext) -> u32 {
    let Some(tid) = ours() else { return 0 };
    let Some(&[nr, clk, tp, _]) = (unsafe { PENDING.get(&tid) }) else {
        return 0;
    };
    let _ = PENDING.remove(&tid);
    if nr != CLOCK_GETTIME_LIBC as u64 {
        return 0;
    }
    let Some(mut slot) = RECORDS.reserve::<Record>(0) else { return 0 };
    let r = unsafe { &mut *slot.as_mut_ptr() };
    r.what = CLOCK_GETTIME_LIBC;
    r.tid = tid;
    r.arg = clk;
    r.ret = ctx.ret::<i32>() as i64;
    r.data = [0; 64];
    let _ = unsafe {
        bpf_probe_read_user_buf(tp as *const u8, &mut r.data[..16])
    };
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
