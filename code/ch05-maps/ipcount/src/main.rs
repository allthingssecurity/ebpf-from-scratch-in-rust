// Attaches the two programs to nginx's cgroup, adds CIDR ranges to the
// blocklist, prints every drop the kernel reports, and at the end prints
// the clients table. The tables stay pinned in /sys/fs/bpf/shop.
// Usage: ipcount SECONDS [CIDR...]    (MAX_CLIENTS=n to shrink the table)
use aya::{
    maps::{lpm_trie::Key, LpmTrie, MapData, PerCpuHashMap, RingBuf},
    programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType},
    EbpfLoader,
};
use ipcount_common::{Blocked, Client};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const PINS: &str = "/sys/fs/bpf/shop";
const CGROUP: &str = "/sys/fs/cgroup/system.slice/nginx.service";

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let secs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    let max: u32 = std::env::var("MAX_CLIENTS").ok()
        .and_then(|s| s.parse().ok()).unwrap_or(1024);

    std::fs::create_dir_all(PINS)?;
    // Maps marked pinned are reused from PINS if they exist there, and
    // created and pinned there if they don't.
    let mut ebpf = EbpfLoader::new()
        .default_map_pin_directory(PINS)
        .map_max_entries("CLIENTS", max)
        .load(aya::include_bytes_aligned!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target-ebpf/bpfel-unknown-none/release/ipcount"
        )))?;
    let cgroup = std::fs::File::open(CGROUP)?;
    for (name, dir) in [("front_in", CgroupSkbAttachType::Ingress),
                        ("front_out", CgroupSkbAttachType::Egress)] {
        let prog: &mut CgroupSkb = ebpf.program_mut(name).unwrap().try_into()?;
        prog.load()?;
        prog.attach(&cgroup, dir, CgroupAttachMode::Single)?;
    }

    let mut blocklist: LpmTrie<_, u32, u8> =
        LpmTrie::try_from(ebpf.map_mut("BLOCKLIST").unwrap())?;
    for cidr in &args[2.min(args.len())..] {
        let (addr, len) = cidr.split_once('/').unwrap_or((cidr, "32"));
        let addr: Ipv4Addr = addr.parse()?;
        // Network byte order, the way the address sits in the packet.
        let key = Key::new(len.parse()?, u32::from(addr).to_be());
        blocklist.insert(&key, &1, 0)?;
        println!("blocking {addr}/{len}");
    }

    println!("counting for {secs} seconds...");
    let mut events = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        while let Some(item) = events.next() {
            let ev: Blocked =
                unsafe { (item.as_ptr() as *const Blocked).read_unaligned() };
            let addr = Ipv4Addr::from(u32::from_be(ev.addr));
            println!("dropped {addr} -> port {} on CPU {}", ev.port, ev.cpu);
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let clients: PerCpuHashMap<&MapData, u32, Client> =
        PerCpuHashMap::try_from(ebpf.map("CLIENTS").unwrap())?;
    let mut rows: Vec<(Ipv4Addr, Vec<Client>)> = clients
        .iter()
        .filter_map(Result::ok)
        .map(|(k, v)| (Ipv4Addr::from(u32::from_be(k)), v.to_vec()))
        .collect();
    let total = |v: &Vec<Client>| v.iter().map(|c| c.requests).sum::<u64>();
    rows.sort_by_key(|r| std::cmp::Reverse(total(&r.1)));
    println!("{} clients in the table (max {max})", rows.len());
    println!("{:<16} {:>8} {:>13} {:>8} {:>10}",
             "client", "requests", "per CPU", "blocked", "bytes out");
    for (addr, per_cpu) in rows.iter().take(12) {
        let req: Vec<String> =
            per_cpu.iter().map(|c| c.requests.to_string()).collect();
        let sum = |f: fn(&Client) -> u64| per_cpu.iter().map(f).sum::<u64>();
        println!("{:<16} {:>8} {:>13} {:>8} {:>10}", addr.to_string(),
                 sum(|c| c.requests), req.join("+"), sum(|c| c.blocked),
                 sum(|c| c.bytes_out));
    }
    Ok(())
}
