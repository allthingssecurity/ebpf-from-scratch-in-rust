// The control plane of tclb: attaches both TC programs, checks every
// backend once a second and keeps only the healthy ones in the table.
// Usage: tclb IFACE ADDR SERVICE_PORT SECONDS [--no-health] BACKEND_PORT...
use anyhow::bail;
use aya::{
    maps::{Array, HashMap, MapData, PerCpuHashMap},
    programs::{SchedClassifier, TcAttachType},
    Ebpf,
};
use std::{
    ffi::CString, net::{SocketAddr, TcpStream}, thread, time::Duration,
};

fn main() -> anyhow::Result<()> {
    let mut args: Vec<String> = std::env::args().collect();
    let health = !args.iter().any(|a| a == "--no-health");
    args.retain(|a| a != "--no-health");
    if args.len() < 6 {
        bail!("usage: tclb IFACE ADDR SERVICE_PORT SECONDS [--no-health] \
               BACKEND_PORT...");
    }
    let iface = CString::new(args[1].as_str())?;
    let addr = &args[2];
    let service: u16 = args[3].parse()?;
    let secs: u64 = args[4].parse()?;
    let ports: Vec<u16> =
        args[5..].iter().map(|p| p.parse()).collect::<Result<_, _>>()?;

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/tclb"
    )))?;
    for (name, dir) in [("lb_ingress", TcAttachType::Ingress),
                        ("lb_egress", TcAttachType::Egress)] {
        let p: &mut SchedClassifier =
            ebpf.program_mut(name).unwrap().try_into()?;
        p.load()?;
        p.attach(&iface, dir)?;
    }
    let mut is_backend: HashMap<_, u16, u8> =
        HashMap::try_from(ebpf.map_mut("IS_BACKEND").unwrap())?;
    for p in &ports {
        is_backend.insert(p, &1, 0)?;
    }
    println!("service {addr}:{service} -> backends {ports:?}, health checks {}",
             if health { "on" } else { "off" });

    let mut header = format!("{:>4}", "sec");
    for p in &ports {
        header += &format!(" {:>8}", format!("conn {p}"));
    }
    println!("{header}  live");
    let mut last = vec![0u64; ports.len()];
    for t in 1..=secs {
        // The health check: can we open a TCP connection to the backend?
        let live: Vec<u16> = ports
            .iter()
            .copied()
            .filter(|&p| !health || up(addr, p))
            .collect();
        let mut backends: Array<_, u16> =
            Array::try_from(ebpf.map_mut("BACKENDS").unwrap())?;
        for (i, p) in live.iter().enumerate() {
            backends.set(i as u32, p, 0)?;
        }
        let mut config: Array<_, u32> =
            Array::try_from(ebpf.map_mut("CONFIG").unwrap())?;
        config.set(0, &(service as u32), 0)?;
        config.set(1, &(live.len() as u32), 0)?;

        thread::sleep(Duration::from_secs(1));
        let conns: PerCpuHashMap<&MapData, u16, u64> =
            PerCpuHashMap::try_from(ebpf.map("CONNS").unwrap())?;
        let mut line = format!("{t:>4}");
        for (i, p) in ports.iter().enumerate() {
            let n: u64 = conns.get(p, 0).map(|v| v.iter().sum()).unwrap_or(0);
            line += &format!(" {:>8}", n - last[i]);
            last[i] = n;
        }
        println!("{line}  {live:?}");
    }
    Ok(())
}

fn up(addr: &str, port: u16) -> bool {
    let sa: SocketAddr = format!("{addr}:{port}").parse().unwrap();
    TcpStream::connect_timeout(&sa, Duration::from_millis(200)).is_ok()
}
