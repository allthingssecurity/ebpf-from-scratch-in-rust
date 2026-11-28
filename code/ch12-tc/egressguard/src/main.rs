// Attaches egressguard to a cgroup, loads the policy from the command line
// and prints every refusal as it happens.
// Usage: egressguard CGROUP SECONDS RULE...
//   RULE is ADDR:PORT (may connect/send there) or serve:PORT (may reply)
use anyhow::{bail, Context};
use aya::{
    maps::{HashMap, RingBuf},
    programs::{
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSockAddr,
    },
    Ebpf,
};
use egressguard_common::{Denied, HOOK_CONNECT};
use std::{fs::File, net::Ipv4Addr, thread, time::Duration, time::Instant};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        bail!("usage: egressguard CGROUP SECONDS RULE...");
    }
    let cgroup = File::open(&args[1]).context("open cgroup")?;
    let secs: u64 = args[2].parse()?;

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/egressguard"
    )))?;
    // Aya attaches through a BPF link, and the kernel runs a link next to
    // any other programs on the cgroup (systemd's, say) by itself. It
    // refuses the AllowMultiple flag on a link with EINVAL, so: Single.
    let mode = CgroupAttachMode::Single;
    let connect: &mut CgroupSockAddr =
        ebpf.program_mut("guard_connect").unwrap().try_into()?;
    connect.load()?;
    connect.attach(&cgroup, mode)?;
    let egress: &mut CgroupSkb =
        ebpf.program_mut("guard_egress").unwrap().try_into()?;
    egress.load()?;
    egress.attach(&cgroup, CgroupSkbAttachType::Egress, mode)?;
    println!("attached to {} (connect4, egress)", args[1]);

    let mut allowed: HashMap<_, u64, u8> =
        HashMap::try_from(ebpf.map_mut("ALLOWED").unwrap())?;
    let mut served: Vec<u16> = Vec::new();
    for rule in &args[3..] {
        let (addr, port) = rule.rsplit_once(':').context("ADDR:PORT")?;
        let port: u16 = port.parse()?;
        if addr == "serve" {
            served.push(port);
            println!("allow replies from port {port}");
        } else {
            let ip: Ipv4Addr = addr.parse()?;
            let key = (u32::from(ip).to_be() as u64) << 32 | port as u64;
            allowed.insert(&key, &1, 0)?;
            println!("allow {ip}:{port}");
        }
    }
    let mut serve_map: HashMap<_, u16, u8> =
        HashMap::try_from(ebpf.map_mut("SERVED").unwrap())?;
    for port in served {
        serve_map.insert(&port, &1, 0)?;
    }

    let mut events = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let (mut conns, mut pkts) = (0, 0);
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        while let Some(item) = events.next() {
            let ev: Denied = unsafe { (item.as_ptr() as *const Denied).read() };
            let dst = Ipv4Addr::from(u32::from_be(ev.daddr));
            let proto = match ev.proto {
                1 => "icmp",
                6 => "tcp",
                17 => "udp",
                _ => "other",
            };
            if ev.hook == HOOK_CONNECT {
                conns += 1;
                let comm = String::from_utf8_lossy(&ev.comm);
                let comm = comm.trim_end_matches('\0');
                println!("DENY connect pid {} {comm} -> {dst}:{} {proto}",
                         ev.pid, ev.dport);
            } else {
                pkts += 1;
                println!("DENY packet -> {dst}:{} {proto}", ev.dport);
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    println!("denied {conns} connects, {pkts} packets");
    Ok(())
}
