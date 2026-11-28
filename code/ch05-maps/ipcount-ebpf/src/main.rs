// Two programs on nginx's cgroup that share one table of clients: the
// ingress one counts new connections per source address and drops sources
// on a CIDR blocklist; the egress one adds up the bytes sent back.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_get_smp_processor_id,
    macros::{cgroup_skb, map},
    maps::{lpm_trie::Key, LpmTrie, LruPerCpuHashMap, RingBuf},
    programs::SkBuffContext,
};
use ipcount_common::{Blocked, Client};

const PASS: i32 = 1;
const DROP: i32 = 0;
const IPPROTO_TCP: u8 = 6;
const SYN: u8 = 0x02;
const ACK: u8 = 0x10;

// Pinned: the tables outlive the loader, so counts survive a restart and
// other tools can read or change them in /sys/fs/bpf/shop/.
#[map]
static CLIENTS: LruPerCpuHashMap<u32, Client> =
    LruPerCpuHashMap::pinned(1024, 0);

#[map]
static BLOCKLIST: LpmTrie<u32, u8> = LpmTrie::pinned(1024, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

// The parts of an IPv4/TCP packet we need. cgroup_skb programs see the
// packet from the IP header on.
struct Tcp4 {
    src: u32, // network byte order, as in the packet
    dst: u32,
    sport: u16,
    dport: u16,
    flags: u8,
}

#[inline(always)]
fn parse(ctx: &SkBuffContext) -> Option<Tcp4> {
    let ver_ihl: u8 = ctx.load(0).ok()?;
    if ver_ihl >> 4 != 4 || ctx.load::<u8>(9).ok()? != IPPROTO_TCP {
        return None;
    }
    let l4 = ((ver_ihl & 0x0f) as usize) * 4;
    Some(Tcp4 {
        src: ctx.load(12).ok()?,
        dst: ctx.load(16).ok()?,
        sport: u16::from_be(ctx.load(l4).ok()?),
        dport: u16::from_be(ctx.load(l4 + 2).ok()?),
        flags: ctx.load(l4 + 13).ok()?,
    })
}

#[inline(always)]
fn web(port: u16) -> bool {
    port == 80 || port == 443
}

#[cgroup_skb(ingress)]
pub fn front_in(ctx: SkBuffContext) -> i32 {
    let Some(p) = parse(&ctx) else { return PASS };
    if !web(p.dport) {
        return PASS;
    }
    let cpu = unsafe { bpf_get_smp_processor_id() };
    if BLOCKLIST.get(&Key::new(32, p.src)).is_some() {
        bump(p.src, |c| c.blocked += 1);
        let ev = Blocked { addr: p.src, port: p.dport, cpu: cpu as u16 };
        let _ = EVENTS.output(&ev, 0);
        return DROP;
    }
    if p.flags & (SYN | ACK) == SYN {
        bump(p.src, |c| c.requests += 1);
    }
    PASS
}

#[cgroup_skb(egress)]
pub fn front_out(ctx: SkBuffContext) -> i32 {
    if let Some(p) = parse(&ctx) {
        if web(p.sport) {
            if let Some(c) = CLIENTS.get_ptr_mut(&p.dst) {
                // This CPU's copy: no other CPU writes it.
                unsafe { (*c).bytes_out += ctx.len() as u64 };
            }
        }
    }
    PASS
}

// Update this CPU's copy of the client's totals, creating the entry if
// needed. When the map is full, the LRU map evicts the least recently
// used client instead of refusing the insert.
#[inline(always)]
fn bump(addr: u32, f: impl Fn(&mut Client)) {
    match CLIENTS.get_ptr_mut(&addr) {
        Some(c) => f(unsafe { &mut *c }),
        None => {
            let mut c = Client::default();
            f(&mut c);
            let _ = CLIENTS.insert(&addr, &c, 0);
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
