// Loads xdpdrop, fills the blocklist from the command line, prints packets
// per second, then the busiest sources. Detaches when it exits.
// Usage: xdpdrop IFACE native|skb SECONDS [CIDR...]
use anyhow::{bail, Context};
use aya::{
    maps::{lpm_trie::Key, LpmTrie, MapData, PerCpuArray, PerCpuHashMap},
    programs::{Xdp, XdpMode},
    Ebpf,
};
use std::{ffi::CString, net::Ipv4Addr, thread, time::Duration};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        bail!("usage: xdpdrop IFACE native|skb SECONDS [CIDR...]");
    }
    let iface = CString::new(args[1].as_str())?;
    let mode = match args[2].as_str() {
        "native" => XdpMode::Driver,
        "skb" => XdpMode::Skb,
        m => bail!("unknown mode {m}"),
    };
    let secs: u64 = args[3].parse()?;

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/xdpdrop"
    )))?;
    let prog: &mut Xdp = ebpf.program_mut("xdpdrop").unwrap().try_into()?;
    prog.load()?;
    prog.attach(&iface, mode)
        .with_context(|| format!("attach to {} in {} mode", args[1], args[2]))?;
    println!("attached to {} in {} mode", args[1], args[2]);

    let mut blocklist: LpmTrie<_, u32, u8> =
        LpmTrie::try_from(ebpf.map_mut("BLOCKLIST").unwrap())?;
    for cidr in &args[4..] {
        let (addr, len) = cidr.split_once('/').unwrap_or((cidr, "32"));
        let addr: Ipv4Addr = addr.parse()?;
        // Network byte order, the way the address sits in the packet.
        let key = Key::new(len.parse()?, u32::from(addr).to_be());
        blocklist.insert(&key, &1, 0)?;
        println!("blocking {addr}/{len}");
    }

    let totals: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.map("TOTALS").unwrap())?;
    let sum = |i: u32| -> u64 {
        totals.get(&i, 0).map(|v| v.iter().sum()).unwrap_or(0)
    };
    println!("{:>4} {:>12} {:>12}", "sec", "passed/s", "dropped/s");
    let (mut pass0, mut drop0) = (sum(0), sum(1));
    for t in 1..=secs {
        thread::sleep(Duration::from_secs(1));
        let (pass, drop) = (sum(0), sum(1));
        println!("{t:>4} {:>12} {:>12}", pass - pass0, drop - drop0);
        (pass0, drop0) = (pass, drop);
    }

    let sources: PerCpuHashMap<&MapData, u32, u64> =
        PerCpuHashMap::try_from(ebpf.map("SOURCES").unwrap())?;
    let mut rows: Vec<(Ipv4Addr, u64)> = sources
        .iter()
        .filter_map(Result::ok)
        .map(|(k, v)| (Ipv4Addr::from(u32::from_be(k)), v.iter().sum()))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    println!("busiest sources:");
    for (addr, n) in rows.iter().take(5) {
        println!("  {addr:<16} {n:>12}");
    }
    Ok(())
}
