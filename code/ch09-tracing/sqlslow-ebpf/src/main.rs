// A slow-query log for a program that has none: uprobes on the system's
// libsqlite3.so. prepare gives us the SQL text, step the time spent.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_user,
        bpf_probe_read_user_buf, generated::bpf_get_attach_cookie,
    },
    macros::{map, uprobe, uretprobe},
    maps::{HashMap, RingBuf},
    programs::{ProbeContext, RetProbeContext},
    EbpfContext,
};

const SQL_LEN: usize = 192;

#[no_mangle] // set by the loader: report statements slower than this
static THRESHOLD_NS: u64 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct Prepare {
    sql: u64,
    len: u64,
    pp_stmt: u64, // where SQLite will write the new statement's address
}

// One prepared statement. Same layout in sqlslow/src/main.rs.
#[repr(C)]
struct Query {
    step_ns: u64,
    steps: u64,
    len: u64,
    sql: [u8; SQL_LEN],
}

#[map] // thread id -> arguments of the sqlite3_prepare_v3 call in progress
static PREPARING: HashMap<u32, Prepare> = HashMap::with_max_entries(1024, 0);
#[map] // statement address -> its SQL and the time spent stepping it
static QUERIES: HashMap<u64, Query> = HashMap::with_max_entries(4096, 0);
#[map] // thread id -> (statement, when sqlite3_step was entered)
static STEPPING: HashMap<u32, (u64, u64)> = HashMap::with_max_entries(1024, 0);
#[map]
static SLOW: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

fn tid() -> u32 {
    bpf_get_current_pid_tgid() as u32
}

// int sqlite3_prepare_v3(sqlite3 *db, const char *sql, int nbyte,
//     unsigned flags, sqlite3_stmt **stmt, const char **tail)
#[uprobe]
pub fn prepare_enter(ctx: ProbeContext) -> u32 {
    let (Some(sql), Some(len), Some(pp_stmt)) =
        (ctx.arg::<u64>(1), ctx.arg::<i32>(2), ctx.arg::<u64>(4))
    else {
        return 0;
    };
    let p = Prepare { sql, len: len as u64, pp_stmt };
    let _ = PREPARING.insert(&tid(), &p, 0);
    0
}

#[uretprobe]
pub fn prepare_exit(ctx: RetProbeContext) -> u32 {
    let tid = tid();
    let Some(p) = (unsafe { PREPARING.get(&tid) }).copied() else { return 0 };
    let _ = PREPARING.remove(&tid);
    if ctx.ret::<i32>() != 0 {
        return 0; // SQLITE_OK is 0; anything else made no statement
    }
    let Ok(stmt) = (unsafe { bpf_probe_read_user(p.pp_stmt as *const u64) })
    else {
        return 0;
    };
    let mut q = Query { step_ns: 0, steps: 0, len: p.len, sql: [0; SQL_LEN] };
    // rusqlite passes a length and no terminating NUL, so read a fixed
    // block and let user space cut it at len.
    let _ = unsafe { bpf_probe_read_user_buf(p.sql as *const u8, &mut q.sql) };
    let _ = QUERIES.insert(&stmt, &q, 0);
    0
}

// int sqlite3_step(sqlite3_stmt *stmt): one row, or the whole statement
// for INSERT and DELETE (including the commit and its fsyncs).
#[uprobe]
pub fn step_enter(ctx: ProbeContext) -> u32 {
    let Some(stmt) = ctx.arg::<u64>(0) else { return 0 };
    let _ = STEPPING.insert(&tid(), &(stmt, unsafe { bpf_ktime_get_ns() }), 0);
    0
}

#[uretprobe]
pub fn step_exit(_ctx: RetProbeContext) -> u32 {
    let tid = tid();
    let Some(&(stmt, t0)) = (unsafe { STEPPING.get(&tid) }) else { return 0 };
    if let Some(q) = QUERIES.get_ptr_mut(&stmt) {
        unsafe {
            (*q).step_ns += bpf_ktime_get_ns() - t0;
            (*q).steps += 1;
        }
    }
    0
}

// sqlite3_reset (cookie 1) and sqlite3_finalize (cookie 2) end one run of
// a statement: report it if it was slow, and start counting again.
#[uprobe]
pub fn stmt_done(ctx: ProbeContext) -> u32 {
    let Some(stmt) = ctx.arg::<u64>(0) else { return 0 };
    let Some(q) = QUERIES.get_ptr_mut(&stmt) else { return 0 };
    let threshold = unsafe { core::ptr::read_volatile(&THRESHOLD_NS) };
    unsafe {
        if (*q).steps > 0 && (*q).step_ns >= threshold {
            let _ = SLOW.output(&*q, 0);
        }
        (*q).step_ns = 0;
        (*q).steps = 0;
        if bpf_get_attach_cookie(ctx.as_ptr()) == 2 {
            let _ = QUERIES.remove(&stmt);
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
