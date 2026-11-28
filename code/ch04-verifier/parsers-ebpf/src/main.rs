// Chapter 4: packet parsers and the verifier. One good parser (hdrparse)
// and, next to it, each mistake the verifier refuses, as its own program in
// the same object, so the loader can try them one at a time.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action::XDP_PASS,
    macros::{map, xdp},
    maps::{HashMap, PerCpuArray},
    programs::XdpContext,
};
use core::{mem::size_of, ptr::read_unaligned};

const ETH_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const TCP_SYN: u8 = 0x02;
const MAX_OPTS: usize = 10;

// What hdrparse saw, by slot.
const PACKETS: u32 = 0;
const TCP: u32 = 1;
const SYN_MSS: u32 = 2; // SYNs that carried an MSS option
const GET: u32 = 3;
const POST: u32 = 4;
const LAST_MSS: u32 = 5;

// Per CPU, so the two CPUs never race on a counter (chapter 5).
#[map]
static COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(8, 0);

// Packets per TCP destination port.
#[map]
static PORTS: HashMap<u16, u64> = HashMap::with_max_entries(64, 0);

// A pointer to a T at `off` bytes into the packet, or None if the packet
// is shorter than that. The verifier wants this comparison with data_end
// before every read. Pointer arithmetic, not integers: see at_int().
#[inline(always)]
fn at<T>(ctx: &XdpContext, off: usize) -> Option<*const T> {
    let p = (ctx.data() as *const u8).wrapping_add(off);
    let end = ctx.data_end() as *const u8;
    if p.wrapping_add(size_of::<T>()) > end {
        return None;
    }
    Some(p.cast())
}

#[inline(always)]
fn read<T: Copy>(ctx: &XdpContext, off: usize) -> Option<T> {
    Some(unsafe { read_unaligned(at::<T>(ctx, off)?) })
}

// The first version of at(), on integers. Correct, and fine at fixed
// offsets, but at a variable offset LLVM turned "p + 1 > end" into
// "p >= end", which the verifier can't use (section 4.9).
#[inline(always)]
fn at_int<T>(ctx: &XdpContext, off: usize) -> Option<*const T> {
    let p = ctx.data() + off;
    if p + size_of::<T>() > ctx.data_end() {
        return None;
    }
    Some(p as *const T)
}

#[inline(always)]
fn read_int<T: Copy>(ctx: &XdpContext, off: usize) -> Option<T> {
    Some(unsafe { read_unaligned(at_int::<T>(ctx, off)?) })
}

#[inline(always)]
fn bump(slot: u32, by: u64) {
    if let Some(n) = COUNTS.get_ptr_mut(slot) {
        unsafe { *n += by }
    }
}

/// Offset of the TCP header, or None if this is not IPv4 TCP.
#[inline(always)]
fn tcp_offset(ctx: &XdpContext) -> Option<usize> {
    if u16::from_be(read(ctx, 12)?) != ETH_P_IP {
        return None;
    }
    let ver_ihl: u8 = read(ctx, ETH_LEN)?;
    if read::<u8>(ctx, ETH_LEN + 9)? != IPPROTO_TCP {
        return None;
    }
    // The IP header's length, in 32-bit words, is in the low 4 bits.
    Some(ETH_LEN + (ver_ihl & 0x0f) as usize * 4)
}

// ---------------------------------------------------------------------
// The good parser: every fix below, together.

#[xdp]
pub fn hdrparse(ctx: XdpContext) -> u32 {
    bump(PACKETS, 1);
    let _ = parse(&ctx);
    XDP_PASS
}

#[inline(always)]
fn parse(ctx: &XdpContext) -> Option<()> {
    let l4 = tcp_offset(ctx)?;
    bump(TCP, 1);
    count_port(u16::from_be(read(ctx, l4 + 2)?));
    let flags: u8 = read(ctx, l4 + 13)?;
    if flags & TCP_SYN != 0 {
        if let Some(mss) = mss_scan::<true>(ctx, l4) {
            bump(SYN_MSS, 1);
            if let Some(n) = COUNTS.get_ptr_mut(LAST_MSS) {
                unsafe { *n = mss as u64 }
            }
        }
        return Some(());
    }
    // The payload starts after the TCP header: data offset, in words.
    let doff = (read::<u8>(ctx, l4 + 12)? >> 4) as usize * 4;
    let method: [u8; 4] = read(ctx, l4 + doff)?;
    match &method {
        b"GET " => bump(GET, 1),
        b"POST" => bump(POST, 1),
        _ => {}
    }
    Some(())
}

#[inline(always)]
fn count_port(port: u16) {
    match PORTS.get_ptr_mut(&port) {
        Some(n) => unsafe { *n += 1 },
        None => {
            let _ = PORTS.insert(&port, &1, 0);
        }
    }
}

// ---------------------------------------------------------------------
// Mistake 1: reading a header without comparing against data_end.

#[xdp]
pub fn nocheck(ctx: XdpContext) -> u32 {
    let p = (ctx.data() + 12) as *const u16;
    let ethertype = u16::from_be(unsafe { read_unaligned(p) });
    if ethertype == ETH_P_IP {
        bump(PACKETS, 1);
    }
    XDP_PASS
}

#[xdp]
pub fn check(ctx: XdpContext) -> u32 {
    if let Some(p) = at::<u16>(&ctx, 12) {
        if u16::from_be(unsafe { read_unaligned(p) }) == ETH_P_IP {
            bump(PACKETS, 1);
        }
    }
    XDP_PASS
}

// ---------------------------------------------------------------------
// Mistake 2: using a map value without checking for NULL.

#[xdp]
pub fn nullmap(ctx: XdpContext) -> u32 {
    let Some(l4) = tcp_offset(&ctx) else { return XDP_PASS };
    let Some(port) = read::<u16>(&ctx, l4 + 2) else { return XDP_PASS };
    // unwrap_unchecked: "I know the key is there". It may not be.
    let n = unsafe { PORTS.get_ptr_mut(&port).unwrap_unchecked() };
    unsafe { *n += 1 };
    XDP_PASS
}

#[cfg(feature = "unwrap")]
#[xdp]
pub fn nullunwrap(ctx: XdpContext) -> u32 {
    let Some(l4) = tcp_offset(&ctx) else { return XDP_PASS };
    let Some(port) = read::<u16>(&ctx, l4 + 2) else { return XDP_PASS };
    let n = PORTS.get_ptr_mut(&port).unwrap();
    unsafe { *n += 1 };
    XDP_PASS
}

#[xdp]
pub fn arraynull(_ctx: XdpContext) -> u32 {
    // An array has every index from 0 to max_entries - 1.
    let n = unsafe { COUNTS.get_ptr_mut(PACKETS).unwrap_unchecked() };
    unsafe { *n += 1 };
    XDP_PASS
}

#[xdp]
pub fn nullcheck(ctx: XdpContext) -> u32 {
    let Some(l4) = tcp_offset(&ctx) else { return XDP_PASS };
    let Some(port) = read::<u16>(&ctx, l4 + 2) else { return XDP_PASS };
    count_port(port);
    XDP_PASS
}

// ---------------------------------------------------------------------
// Mistake 3: a loop the verifier can't see the end of.

/// The MSS from a SYN's TCP options. BOUNDED: at most MAX_OPTS options,
/// and an option shorter than 2 bytes ends the scan.
#[inline(always)]
fn mss_scan<const BOUNDED: bool>(ctx: &XdpContext, l4: usize) -> Option<u16> {
    let end = l4 + (read::<u8>(ctx, l4 + 12)? >> 4) as usize * 4;
    let mut off = l4 + 20;
    let mut n = 0;
    while off < end {
        if BOUNDED {
            if n == MAX_OPTS {
                return None;
            }
            n += 1;
        }
        let kind: u8 = read(ctx, off)?;
        if kind == 0 {
            return None; // end of options
        }
        if kind == 1 {
            off += 1; // padding
            continue;
        }
        let len: u8 = read(ctx, off + 1)?;
        if kind == 2 && len == 4 {
            return Some(u16::from_be(read(ctx, off + 2)?));
        }
        if BOUNDED && len < 2 {
            return None;
        }
        off += len as usize; // unbounded: len 0 never moves again
    }
    None
}

#[xdp]
pub fn optloop(ctx: XdpContext) -> u32 {
    if let Some(l4) = tcp_offset(&ctx) {
        if let Some(mss) = mss_scan::<false>(&ctx, l4) {
            bump(LAST_MSS, mss as u64);
        }
    }
    XDP_PASS
}

#[xdp]
pub fn optbounded(ctx: XdpContext) -> u32 {
    if let Some(l4) = tcp_offset(&ctx) {
        if let Some(mss) = mss_scan::<true>(&ctx, l4) {
            bump(LAST_MSS, mss as u64);
        }
    }
    XDP_PASS
}

// ---------------------------------------------------------------------
// Mistake 4: a variable offset checked against the wrong thing.

#[xdp]
pub fn lenfield(ctx: XdpContext) -> u32 {
    let Some(l4) = tcp_offset(&ctx) else { return XDP_PASS };
    let Some(doff) = read::<u8>(&ctx, l4 + 12) else { return XDP_PASS };
    let payload = l4 + (doff >> 4) as usize * 4;
    let Some(tot_len) = read::<u16>(&ctx, ETH_LEN + 2) else {
        return XDP_PASS;
    };
    // The IP header says how long the packet is. The verifier doesn't care.
    if ETH_LEN + (u16::from_be(tot_len) as usize) < payload + 4 {
        return XDP_PASS;
    }
    let p = (ctx.data() + payload) as *const [u8; 4];
    if unsafe { read_unaligned(p) } == *b"GET " {
        bump(GET, 1);
    }
    XDP_PASS
}

#[xdp]
pub fn endcheck(ctx: XdpContext) -> u32 {
    let Some(l4) = tcp_offset(&ctx) else { return XDP_PASS };
    let Some(doff) = read::<u8>(&ctx, l4 + 12) else { return XDP_PASS };
    let payload = l4 + (doff >> 4) as usize * 4;
    if read::<[u8; 4]>(&ctx, payload) == Some(*b"GET ") {
        bump(GET, 1);
    }
    XDP_PASS
}

// ---------------------------------------------------------------------
// Mistake 5: correct Rust the verifier can't follow.

/// The packet as a slice, indexed with Rust's own bounds checks.
#[xdp]
pub fn slice(ctx: XdpContext) -> u32 {
    let len = ctx.data_end() - ctx.data();
    let pkt =
        unsafe { core::slice::from_raw_parts(ctx.data() as *const u8, len) };
    if let Some(&[hi, lo]) = pkt.get(12..14) {
        if u16::from_be_bytes([hi, lo]) == ETH_P_IP {
            bump(PACKETS, 1);
        }
    }
    XDP_PASS
}

/// The length check written as a subtraction.
#[xdp]
pub fn lencheck(ctx: XdpContext) -> u32 {
    if ctx.data_end() - ctx.data() < 14 {
        return XDP_PASS;
    }
    let p = (ctx.data() + 12) as *const u16;
    if u16::from_be(unsafe { read_unaligned(p) }) == ETH_P_IP {
        bump(PACKETS, 1);
    }
    XDP_PASS
}

/// optbounded's scan, with the integer at_int(): rejected.
#[xdp]
pub fn optint(ctx: XdpContext) -> u32 {
    let Some(l4) = tcp_offset(&ctx) else { return XDP_PASS };
    let Some(doff) = read::<u8>(&ctx, l4 + 12) else { return XDP_PASS };
    let end = l4 + (doff >> 4) as usize * 4;
    let mut off = l4 + 20;
    for _ in 0..MAX_OPTS {
        if off >= end {
            break;
        }
        let Some(kind) = read_int::<u8>(&ctx, off) else { break };
        if kind == 0 {
            break;
        }
        if kind == 1 {
            off += 1;
            continue;
        }
        let Some(len) = read_int::<u8>(&ctx, off + 1) else { break };
        if kind == 2 && len == 4 {
            bump(SYN_MSS, 1);
            break;
        }
        if len < 2 {
            break;
        }
        off += len as usize;
    }
    XDP_PASS
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
