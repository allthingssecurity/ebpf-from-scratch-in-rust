// Attaches paydelay to an interface's egress and delays one port's packets.
// Usage: paydelay IFACE to|from PORT DELAY_MS SECONDS
// The interface needs the fq qdisc, or the departure times are ignored:
//   tc qdisc replace dev IFACE root fq
use anyhow::bail;
use aya::{
    maps::{Array, MapData, PerCpuArray},
    programs::{SchedClassifier, TcAttachType},
    Ebpf,
};
use std::{ffi::CString, thread, time::Duration};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 || !["to", "from"].contains(&args[2].as_str()) {
        bail!("usage: paydelay IFACE to|from PORT DELAY_MS SECONDS");
    }
    let iface = CString::new(args[1].as_str())?;
    let from = (args[2] == "from") as u64;
    let port: u64 = args[3].parse()?;
    let ms: u64 = args[4].parse()?;
    let secs: u64 = args[5].parse()?;

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/paydelay"
    )))?;
    let mut config: Array<_, u64> =
        Array::try_from(ebpf.map_mut("CONFIG").unwrap())?;
    config.set(0, &port, 0)?;
    config.set(1, &from, 0)?;
    config.set(2, &(ms * 1_000_000), 0)?;
    let prog: &mut SchedClassifier =
        ebpf.program_mut("paydelay").unwrap().try_into()?;
    prog.load()?;
    prog.attach(&iface, TcAttachType::Egress)?; // a TCX link, gone on exit
    println!("delaying TCP packets {} port {port} on {} by {ms} ms \
              for {secs} s", args[2], args[1]);
    thread::sleep(Duration::from_secs(secs));

    let stats: PerCpuArray<&MapData, u64> =
        PerCpuArray::try_from(ebpf.map("STATS").unwrap())?;
    let delayed: u64 = stats.get(&0, 0)?.iter().sum();
    let syn: u64 = stats.get(&1, 0)?.iter().sum();
    println!("packets delayed {delayed}, handshake packets passed {syn}");
    Ok(())
}
