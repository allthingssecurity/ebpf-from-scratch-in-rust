// Attaches dscpmark to an interface's egress, sets which ports get which
// DSCP value, waits, then prints packets per destination port.
// Usage: dscpmark IFACE SECONDS [PORT=DSCP...]
use anyhow::{bail, Context};
use aya::{
    maps::{HashMap, MapData, PerCpuHashMap},
    programs::{SchedClassifier, TcAttachType},
    Ebpf,
};
use std::{ffi::CString, thread, time::Duration};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        bail!("usage: dscpmark IFACE SECONDS [PORT=DSCP...]");
    }
    let iface = CString::new(args[1].as_str())?;
    let secs: u64 = args[2].parse()?;

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/dscpmark"
    )))?;
    let prog: &mut SchedClassifier =
        ebpf.program_mut("dscpmark").unwrap().try_into()?;
    prog.load()?;
    // On kernels from 6.6 on, Aya attaches through TCX links: no qdisc to
    // set up, and the program goes away when this process exits.
    prog.attach(&iface, TcAttachType::Egress)?;
    println!("attached to {} egress", args[1]);

    let mut mark: HashMap<_, u16, u8> =
        HashMap::try_from(ebpf.map_mut("MARK").unwrap())?;
    for rule in &args[3..] {
        let (port, dscp) = rule.split_once('=').context("PORT=DSCP")?;
        mark.insert(&port.parse()?, &dscp.parse()?, 0)?;
        println!("port {port}: DSCP {dscp}");
    }
    thread::sleep(Duration::from_secs(secs));

    let packets: PerCpuHashMap<&MapData, u16, u64> =
        PerCpuHashMap::try_from(ebpf.map("PACKETS").unwrap())?;
    let mut rows: Vec<(u16, u64)> = packets
        .iter()
        .filter_map(Result::ok)
        .map(|(port, n)| (port, n.iter().sum()))
        .collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    println!("{:>8} {:>10}", "dst port", "packets");
    for (port, n) in rows.iter().take(8) {
        println!("{port:>8} {n:>10}");
    }
    Ok(())
}
