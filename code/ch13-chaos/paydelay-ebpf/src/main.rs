// A TC egress program that delays the TCP packets of one port. It does not
// hold packets itself: it writes a departure time into each one, and the
// fq qdisc behind it keeps the packet until then.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{__sk_buff, TC_ACT_OK},
    helpers::bpf_ktime_get_ns,
    macros::{classifier, map},
    maps::{Array, PerCpuArray},
    programs::TcContext,
    EbpfContext,
};

const ETH_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const TCP_SYN: u8 = 0x02;

// Set by the loader: [0] port, [1] 0 = packets to the port, 1 = packets
// from it, [2] delay in nanoseconds.
#[map]
static CONFIG: Array<u64> = Array::with_max_entries(3, 0);

// [0] packets delayed, [1] packets of the port let through (handshake).
#[map]
static STATS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

#[classifier]
pub fn paydelay(ctx: TcContext) -> i32 {
    let _ = delay(&ctx);
    TC_ACT_OK as i32 // never drop, only delay
}

#[inline(always)]
fn delay(ctx: &TcContext) -> Result<(), i64> {
    let (Some(&port), Some(&from), Some(&ns)) =
        (CONFIG.get(0), CONFIG.get(1), CONFIG.get(2))
    else {
        return Ok(());
    };
    if u16::from_be(ctx.load(12)?) != ETH_P_IP {
        return Ok(());
    }
    if ctx.load::<u8>(ETH_LEN + 9)? != IPPROTO_TCP {
        return Ok(());
    }
    let ihl: u8 = ctx.load(ETH_LEN)?;
    let l4 = ETH_LEN + ((ihl & 0x0f) as usize) * 4;
    let off = if from == 1 { l4 } else { l4 + 2 }; // source or dest port
    if u16::from_be(ctx.load(off)?) as u64 != port {
        return Ok(());
    }
    // Leave the handshake alone, so connect() still succeeds at once and
    // the delay lands on the request or the reply.
    if ctx.load::<u8>(l4 + 13)? & TCP_SYN != 0 {
        bump(1);
        return Ok(());
    }
    // TCP may already have set a departure time (for pacing); never move
    // a packet earlier than that.
    let skb = ctx.as_ptr() as *mut __sk_buff;
    let now = unsafe { bpf_ktime_get_ns() };
    let base = unsafe { (*skb).tstamp }.max(now);
    unsafe { (*skb).tstamp = base + ns };
    bump(0);
    Ok(())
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

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
