// An egress policy for one cgroup: connect() only to allowed destinations,
// packets only to allowed destinations or as replies from served ports.
// Everything else is refused and reported to user space.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::{cgroup_skb, cgroup_sock_addr, map},
    maps::{HashMap, RingBuf},
    programs::{SkBuffContext, SockAddrContext},
};
use egressguard_common::{Denied, HOOK_CONNECT, HOOK_PACKET};

const ALLOW: i32 = 1;
const DENY: i32 = 0;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

// Allowed destinations. Key: address (network byte order) << 32 | port.
#[map]
static ALLOWED: HashMap<u64, u8> = HashMap::with_max_entries(256, 0);

// Local ports we serve on: packets from them are replies, so they may go
// back to whoever asked (over loopback only).
#[map]
static SERVED: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

#[inline(always)]
fn allowed(daddr: u32, dport: u16) -> bool {
    let key = (daddr as u64) << 32 | dport as u64;
    unsafe { ALLOWED.get(&key).is_some() }
}

#[inline(always)]
fn report(hook: u8, pid: u32, comm: [u8; 16], daddr: u32, dport: u16,
          proto: u8) {
    let ev = Denied { pid, daddr, dport, proto, hook, comm };
    let _ = EVENTS.output(&ev, 0);
}

// Runs inside connect(), in the calling process: we know who is asking.
#[cgroup_sock_addr(connect4)]
pub fn guard_connect(ctx: SockAddrContext) -> i32 {
    let sa = unsafe { &*ctx.sock_addr };
    let daddr = sa.user_ip4;
    let dport = u16::from_be(sa.user_port as u16);
    if allowed(daddr, dport) {
        return ALLOW;
    }
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let comm = bpf_get_current_comm().unwrap_or([0; 16]);
    report(HOOK_CONNECT, pid, comm, daddr, dport, sa.protocol as u8);
    DENY // connect() returns EPERM
}

// Runs for every packet a socket in the cgroup sends, including the ones
// that never call connect(): ping, unconnected UDP, raw sockets.
#[cgroup_skb(egress)]
pub fn guard_egress(ctx: SkBuffContext) -> i32 {
    match verdict(&ctx) {
        Ok(v) => v,
        Err(_) => DENY,
    }
}

#[inline(always)]
fn verdict(ctx: &SkBuffContext) -> Result<i32, i64> {
    // cgroup_skb sees the packet from its IP header on.
    let ver_ihl: u8 = ctx.load(0)?;
    if ver_ihl >> 4 != 4 {
        report(HOOK_PACKET, 0, [0; 16], 0, 0, 0);
        return Ok(DENY);
    }
    let proto: u8 = ctx.load(9)?;
    let daddr: u32 = ctx.load(16)?;
    let (mut sport, mut dport) = (0u16, 0u16);
    if proto == IPPROTO_TCP || proto == IPPROTO_UDP {
        let l4 = ((ver_ihl & 0x0f) as usize) * 4;
        sport = u16::from_be(ctx.load(l4)?);
        dport = u16::from_be(ctx.load(l4 + 2)?);
    }
    if allowed(daddr, dport) {
        return Ok(ALLOW);
    }
    // A separate test, not `allowed(..) || reply`: LLVM turned that into
    // an OR of the two lookup results, which the verifier rejects
    // ("R6 pointer |= pointer prohibited").
    let loopback = daddr & 0xff == 127; // first byte in network order
    if loopback && unsafe { SERVED.get(&sport).is_some() } {
        return Ok(ALLOW);
    }
    report(HOOK_PACKET, 0, [0; 16], daddr, dport, proto);
    Ok(DENY)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
