// A TC program on egress: counts packets per destination port and stamps
// a DSCP value (a priority class routers can act on) on chosen ports.
#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::TC_ACT_OK,
    macros::{classifier, map},
    maps::{HashMap, PerCpuHashMap},
    programs::TcContext,
};

const ETH_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const TOS_OFF: usize = ETH_LEN + 1;
const CSUM_OFF: usize = ETH_LEN + 10;

// Destination port -> DSCP value to set (46 is "expedited forwarding").
#[map]
static MARK: HashMap<u16, u8> = HashMap::with_max_entries(64, 0);

// Packets per destination port.
#[map]
static PACKETS: PerCpuHashMap<u16, u64> =
    PerCpuHashMap::with_max_entries(1024, 0);

#[classifier]
pub fn dscpmark(ctx: TcContext) -> i32 {
    let _ = mark(&ctx);
    TC_ACT_OK as i32 // never drop: this program only rewrites and counts
}

#[inline(always)]
fn mark(ctx: &TcContext) -> Result<(), i64> {
    let ethertype = u16::from_be(ctx.load(12)?);
    if ethertype != ETH_P_IP {
        return Ok(());
    }
    let ver_ihl: u8 = ctx.load(ETH_LEN)?;
    let proto: u8 = ctx.load(ETH_LEN + 9)?;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Ok(());
    }
    let l4 = ETH_LEN + ((ver_ihl & 0x0f) as usize) * 4;
    let dport = u16::from_be(ctx.load(l4 + 2)?);
    match PACKETS.get_ptr_mut(&dport) {
        Some(n) => unsafe { *n += 1 },
        None => {
            let _ = PACKETS.insert(&dport, &1, 0);
        }
    }
    let Some(&dscp) = (unsafe { MARK.get(&dport) }) else { return Ok(()) };

    // TOS byte: DSCP in the top six bits, ECN in the bottom two (kept).
    // The IP checksum covers it, in the 16-bit word it shares with
    // version/IHL, so we patch the checksum with the old and new word.
    let tos: u8 = ctx.load(TOS_OFF)?;
    let new_tos = dscp << 2 | (tos & 0x03);
    if new_tos == tos {
        return Ok(());
    }
    let old_word = u16::from_be_bytes([ver_ihl, tos]).to_be();
    let new_word = u16::from_be_bytes([ver_ihl, new_tos]).to_be();
    ctx.store(TOS_OFF, &new_tos, 0)?;
    ctx.l3_csum_replace(CSUM_OFF, old_word as u64, new_word as u64, 2)?;
    Ok(())
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
