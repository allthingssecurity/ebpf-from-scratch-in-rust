// A small L4 load balancer in two TC programs. Clients connect to one
// port (the service port); ingress rewrites the destination port to one
// of the backends, picked by a hash of the client's address and port, and
// egress rewrites the backend's replies so they come from the service port.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_OK,
    macros::{classifier, map},
    maps::{Array, HashMap, PerCpuHashMap},
    programs::TcContext,
};

const ETH_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const TCP_SYN: u8 = 0x02;
const MAX_BACKENDS: u32 = 8;

// CONFIG[0]: service port, CONFIG[1]: number of live backends.
#[map]
static CONFIG: Array<u32> = Array::with_max_entries(2, 0);
// Backend ports, live ones first. The loader rewrites this table.
#[map]
static BACKENDS: Array<u16> = Array::with_max_entries(MAX_BACKENDS, 0);
// Every port that is a backend, for the egress side.
#[map]
static IS_BACKEND: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);
// New connections (SYNs) sent to each backend port.
#[map]
static CONNS: PerCpuHashMap<u16, u64> = PerCpuHashMap::with_max_entries(64, 0);

struct Tcp {
    saddr: u32,
    sport: u16,
    dport: u16,
    flags: u8,
    off: usize, // offset of the TCP header
}

#[inline(always)]
fn tcp(ctx: &TcContext) -> Result<Option<Tcp>, i64> {
    if u16::from_be(ctx.load(12)?) != ETH_P_IP {
        return Ok(None);
    }
    let ver_ihl: u8 = ctx.load(ETH_LEN)?;
    if ctx.load::<u8>(ETH_LEN + 9)? != IPPROTO_TCP {
        return Ok(None);
    }
    let off = ETH_LEN + ((ver_ihl & 0x0f) as usize) * 4;
    Ok(Some(Tcp {
        saddr: ctx.load(ETH_LEN + 12)?,
        sport: u16::from_be(ctx.load(off)?),
        dport: u16::from_be(ctx.load(off + 2)?),
        flags: ctx.load(off + 13)?,
        off,
    }))
}

const SPORT: usize = 0; // offsets inside the TCP header
const DPORT: usize = 2;
const CHECK: usize = 16;

// Replace a port and patch the TCP checksum. Ports are not part of the
// pseudo-header, so no BPF_F_PSEUDO_HDR flag.
#[inline(always)]
fn set_port(ctx: &TcContext, t: &Tcp, field: usize, old: u16, new: u16)
    -> Result<(), i64> {
    let (old, new) = (old.to_be(), new.to_be());
    ctx.store(t.off + field, &new, 0)?;
    ctx.l4_csum_replace(t.off + CHECK, old as u64, new as u64, 2)
}

#[classifier]
pub fn lb_ingress(ctx: TcContext) -> i32 {
    let _ = ingress(&ctx);
    TC_ACT_OK as i32
}

#[inline(always)]
fn ingress(ctx: &TcContext) -> Result<(), i64> {
    let Some(t) = tcp(ctx)? else { return Ok(()) };
    let service = CONFIG.get(0).copied().unwrap_or(0);
    let live = CONFIG.get(1).copied().unwrap_or(0);
    if t.dport as u32 != service || live == 0 || live > MAX_BACKENDS {
        return Ok(());
    }
    // Same client address and port -> same backend, for every packet of
    // the connection, with no per-connection state.
    let h = (t.saddr ^ (t.sport as u32)).wrapping_mul(0x9e37_79b1) >> 16;
    let slot = h % live;
    let Some(&port) = BACKENDS.get(slot) else { return Ok(()) };
    if t.flags & TCP_SYN != 0 {
        match CONNS.get_ptr_mut(&port) {
            Some(n) => unsafe { *n += 1 },
            None => {
                let _ = CONNS.insert(&port, &1, 0);
            }
        }
    }
    set_port(ctx, &t, DPORT, t.dport, port)
}

#[classifier]
pub fn lb_egress(ctx: TcContext) -> i32 {
    let _ = egress(&ctx);
    TC_ACT_OK as i32
}

#[inline(always)]
fn egress(ctx: &TcContext) -> Result<(), i64> {
    let Some(t) = tcp(ctx)? else { return Ok(()) };
    if unsafe { IS_BACKEND.get(&t.sport) }.is_none() {
        return Ok(());
    }
    let service = CONFIG.get(0).copied().unwrap_or(0) as u16;
    set_port(ctx, &t, SPORT, t.sport, service)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
