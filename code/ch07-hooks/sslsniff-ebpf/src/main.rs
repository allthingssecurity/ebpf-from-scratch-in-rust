// Copies the plaintext that goes into SSL_write and comes out of SSL_read,
// in any process that uses the system's libssl.so.3.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid,
              bpf_probe_read_user_buf},
    macros::{map, uprobe, uretprobe},
    maps::{HashMap, RingBuf},
    programs::{ProbeContext, RetProbeContext},
};
use sslsniff_common::{Event, DIR_READ, DIR_WRITE, MAX_DATA};

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

// SSL_read fills its buffer only by the time it returns, so the entry probe
// parks the buffer pointer here, keyed by thread id, for the return probe.
#[map]
static READ_BUF: HashMap<u64, u64> = HashMap::with_max_entries(1024, 0);

// int SSL_write(SSL *ssl, const void *buf, int num)
#[uprobe]
pub fn ssl_write(ctx: ProbeContext) -> u32 {
    let (Some(buf), Some(num)) = (ctx.arg::<u64>(1), ctx.arg::<i32>(2)) else {
        return 0;
    };
    emit(DIR_WRITE, buf, num);
    0
}

// int SSL_read(SSL *ssl, void *buf, int num)
#[uprobe]
pub fn ssl_read_enter(ctx: ProbeContext) -> u32 {
    if let Some(buf) = ctx.arg::<u64>(1) {
        let _ = READ_BUF.insert(&bpf_get_current_pid_tgid(), &buf, 0);
    }
    0
}

#[uretprobe]
pub fn ssl_read_exit(ctx: RetProbeContext) -> u32 {
    let tid = bpf_get_current_pid_tgid();
    let Some(&buf) = (unsafe { READ_BUF.get(&tid) }) else { return 0 };
    let _ = READ_BUF.remove(&tid);
    emit(DIR_READ, buf, ctx.ret::<i32>()); // bytes read, or <= 0 on error
    0
}

fn emit(dir: u8, buf: u64, len: i32) {
    if len <= 0 {
        return;
    }
    let Some(mut slot) = EVENTS.reserve::<Event>(0) else { return };
    let ev = unsafe { &mut *slot.as_mut_ptr() };
    ev.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    ev.len = len as u32;
    ev.dir = dir;
    ev.comm = bpf_get_current_comm().unwrap_or([0; 16]);
    // The verifier must see that the copy never runs past `data`.
    let n = (len as usize).min(MAX_DATA);
    let dst = &mut ev.data[..n];
    if unsafe { bpf_probe_read_user_buf(buf as *const u8, dst) }.is_err() {
        slot.discard(0);
        return;
    }
    slot.submit(0);
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
