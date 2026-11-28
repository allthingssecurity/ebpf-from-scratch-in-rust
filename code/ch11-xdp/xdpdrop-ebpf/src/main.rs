// Runs in the NIC driver for every received packet: counts packets per
// source address and drops sources that match a CIDR blocklist.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action::{XDP_DROP, XDP_PASS},
    macros::{map, xdp},
    maps::{lpm_trie::Key, LpmTrie, LruPerCpuHashMap, PerCpuArray},
    programs::XdpContext,
};
use core::ptr::read_unaligned;

const ETH_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const SSH: u16 = 22;
const PASSED: u32 = 0;
const DROPPED: u32 = 1;

// Blocked prefixes. Keys hold the address in network byte order, as it
// sits in the packet, so the program never swaps bytes.
#[map]
static BLOCKLIST: LpmTrie<u32, u8> = LpmTrie::with_max_entries(1024, 0);

// Packets per source. LRU: a flood from many addresses evicts the oldest
// entries instead of filling the map and blinding us.
#[map]
static SOURCES: LruPerCpuHashMap<u32, u64> =
    LruPerCpuHashMap::with_max_entries(16384, 0);

// Index 0: passed, 1: dropped. Per CPU, so the two CPUs never share a line.
#[map]
static TOTALS: PerCpuArray<u64> = PerCpuArray::with_max_entries(2, 0);

#[xdp]
pub fn xdpdrop(ctx: XdpContext) -> u32 {
    let action = verdict(&ctx).unwrap_or(XDP_PASS);
    let slot = if action == XDP_DROP { DROPPED } else { PASSED };
    if let Some(n) = TOTALS.get_ptr_mut(slot) {
        unsafe { *n += 1 }
    }
    action
}

// A pointer to a T at `off` bytes into the packet, or None if the packet
// is too short. The verifier insists on this check before every read.
#[inline(always)]
fn at<T>(ctx: &XdpContext, off: usize) -> Option<*const T> {
    let p = ctx.data() + off;
    if p + core::mem::size_of::<T>() > ctx.data_end() {
        return None;
    }
    Some(p as *const T)
}

#[inline(always)]
fn verdict(ctx: &XdpContext) -> Option<u32> {
    let ethertype = u16::from_be(unsafe { read_unaligned(at(ctx, 12)?) });
    if ethertype != ETH_P_IP {
        return Some(XDP_PASS);
    }
    let ver_ihl: u8 = unsafe { *at(ctx, ETH_LEN)? };
    let proto: u8 = unsafe { *at(ctx, ETH_LEN + 9)? };
    let src: u32 = unsafe { read_unaligned(at(ctx, ETH_LEN + 12)?) };
    count(src);

    // Never drop SSH, in either direction: we manage this VM over it.
    if proto == IPPROTO_TCP {
        let l4 = ETH_LEN + ((ver_ihl & 0x0f) as usize) * 4;
        let sport = u16::from_be(unsafe { read_unaligned(at(ctx, l4)?) });
        let dport = u16::from_be(unsafe { read_unaligned(at(ctx, l4 + 2)?) });
        if sport == SSH || dport == SSH {
            return Some(XDP_PASS);
        }
    }
    if BLOCKLIST.get(&Key::new(32, src)).is_some() {
        return Some(XDP_DROP);
    }
    Some(XDP_PASS)
}

#[inline(always)]
fn count(src: u32) {
    match SOURCES.get_ptr_mut(&src) {
        Some(n) => unsafe { *n += 1 },
        None => {
            let _ = SOURCES.insert(&src, &1, 0);
        }
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
