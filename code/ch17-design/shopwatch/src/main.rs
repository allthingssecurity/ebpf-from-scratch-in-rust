// shopwatch: one agent for the shop. Reads one config file, loads one
// eBPF object, attaches every program, and serves every map as plain-text
// metrics over HTTP. Usage: shopwatch [CONFIG]  (default /etc/shopwatch.conf)
use anyhow::{anyhow, Context};
use aya::{
    maps::{lpm_trie::Key, LpmTrie, MapData, PerCpuArray, PerCpuHashMap},
    maps::RingBuf,
    programs::{
        uprobe::{UProbeAttachLocation, UProbeAttachPoint, UProbeScope},
        CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, KProbe, Lsm,
        TracePoint, UProbe,
    },
    Btf, Ebpf, EbpfLoader,
};
use object::{Object, ObjectSymbol};
use shopwatch_common::*;
use std::{
    fmt::Write as _,
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::unix::fs::MetadataExt,
    time::Duration,
};

mod config;
use config::Config;

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1);
    let path = path.as_deref().unwrap_or("/etc/shopwatch.conf");
    let cfg = Config::read(path)?;

    std::fs::create_dir_all(&cfg.pin_dir)?;
    // On cgroup v2 a cgroup's id is the inode number of its directory.
    let shop = std::fs::metadata(&cfg.shop_cgroup)
        .context("shop-cgroup")?
        .ino();
    // Maps declared pinned are reused from pin_dir when they exist there,
    // so a new version of the agent continues the old one's counts.
    let mut ebpf = EbpfLoader::new()
        .default_map_pin_directory(&cfg.pin_dir)
        .override_global("SHOP_CGROUP", &shop, true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target-ebpf/bpfel-unknown-none/release/shopwatch"
        )))?;
    let n = attach_all(&mut ebpf, &cfg)?;
    fill_tables(&mut ebpf, &cfg)?;

    let listener = TcpListener::bind(&cfg.listen)?;
    listener.set_nonblocking(true)?;
    println!("shopwatch: {n} programs attached, metrics on {}", cfg.listen);
    let mut alerts = RingBuf::try_from(ebpf.take_map("ALERTS").unwrap())?;
    let mut alert_count = 0u64;
    // One thread: drain alerts, answer a scrape if one is waiting, sleep.
    loop {
        while let Some(item) = alerts.next() {
            let a = unsafe { (item.as_ptr() as *const Alert).read_unaligned() };
            alert_count += 1;
            println!(
                "ALERT honeytoken {} opened by pid {} ({}) uid {} cgroup {}",
                cstr(&a.path), a.pid, cstr(&a.comm), a.uid, a.cgroup
            );
        }
        match listener.accept() {
            Ok((s, _)) => {
                let text = metrics(&ebpf, &cfg, alert_count)?;
                if let Err(e) = serve(s, &text) {
                    eprintln!("scrape: {e}");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => eprintln!("accept: {e}"),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn attach_all(ebpf: &mut Ebpf, cfg: &Config) -> anyhow::Result<usize> {
    let tracepoints = [
        ("exec", "sched", "sched_process_exec"),
        // sched_switch and block_bio_queue are not syscall tracepoints, so
        // chapter 1's CPU-0 bug does not touch them; HITS shows it.
        ("switch", "sched", "sched_switch"),
        ("bio", "block", "block_bio_queue"),
    ];
    for (name, cat, tp) in tracepoints {
        let p: &mut TracePoint = prog(ebpf, name)?.try_into()?;
        p.load()?;
        p.attach(cat, tp).with_context(|| format!("attach {name}"))?;
    }
    let kprobes = [
        ("fsync_enter", "do_fsync"),
        ("fsync_exit", "do_fsync"),
        ("tcp_send", "tcp_sendmsg"),
        ("tcp_recv", "tcp_cleanup_rbuf"),
    ];
    for (name, func) in kprobes {
        let p: &mut KProbe = prog(ebpf, name)?.try_into()?;
        p.load()?;
        p.attach(func, 0).with_context(|| format!("attach {name}"))?;
    }

    // The backend's request functions, found by their mangled names.
    let bin = cfg.shop_binary.as_str();
    let handle = rust_fn(bin, "handle")?;
    let names = ENDPOINTS[1..]
        .iter()
        .map(|e| rust_fn(bin, e))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let points: Vec<UProbeAttachPoint> = names
        .iter()
        .enumerate()
        .map(|(i, n)| UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(n),
            cookie: Some(i as u64 + 1), // the row in COST
        })
        .collect();
    let all = UProbeScope::AllProcesses;
    for name in ["handle_enter", "handle_exit"] {
        let p: &mut UProbe = prog(ebpf, name)?.try_into()?;
        p.load()?;
        p.attach([handle.as_str()], bin, all)
            .with_context(|| format!("attach {name}"))?;
    }
    let p: &mut UProbe = prog(ebpf, "handler_enter")?.try_into()?;
    p.load()?;
    p.attach(&points, bin, all).context("attach handler_enter")?;

    let front = std::fs::File::open(&cfg.front_cgroup)?;
    for (name, dir) in [
        ("skb_in", CgroupSkbAttachType::Ingress),
        ("skb_out", CgroupSkbAttachType::Egress),
    ] {
        let p: &mut CgroupSkb = prog(ebpf, name)?.try_into()?;
        p.load()?;
        p.attach(&front, dir, CgroupAttachMode::Single)?;
    }

    let btf = Btf::from_sys_fs()?; // LSM programs attach by BTF id
    let p: &mut Lsm = prog(ebpf, "file_open")?.try_into()?;
    p.load("file_open", &btf)?;
    p.attach()?;
    Ok(ebpf.programs().count())
}

fn prog<'a>(
    ebpf: &'a mut Ebpf,
    name: &str,
) -> anyhow::Result<&'a mut aya::programs::Program> {
    ebpf.program_mut(name).ok_or_else(|| anyhow!("no program {name}"))
}

// The config file is the source of truth for the pinned tables: whatever
// an old version or an operator left in them is replaced.
fn fill_tables(ebpf: &mut Ebpf, cfg: &Config) -> anyhow::Result<()> {
    let mut block: LpmTrie<_, u32, u8> =
        LpmTrie::try_from(ebpf.map_mut("BLOCKLIST").unwrap())?;
    let old: Vec<_> = block.keys().filter_map(Result::ok).collect();
    for k in old {
        block.remove(&k)?;
    }
    for (addr, len) in &cfg.block {
        // Network byte order, the way the address sits in the packet.
        block.insert(&Key::new(*len, u32::from(*addr).to_be()), &1, 0)?;
    }
    let mut honey: LpmTrie<_, [u8; PATH_LEN], u8> =
        LpmTrie::try_from(ebpf.map_mut("HONEY").unwrap())?;
    let old: Vec<_> = honey.keys().filter_map(Result::ok).collect();
    for k in old {
        honey.remove(&k)?;
    }
    for p in &cfg.honeytokens {
        let mut data = [0u8; PATH_LEN];
        data[..p.len()].copy_from_slice(p.as_bytes());
        let bits = (p.len() as u32 + 1) * 8; // the path and its NUL
        honey.insert(&Key::new(bits, data), &1, 0)?;
    }
    Ok(())
}

fn serve(mut s: TcpStream, text: &str) -> std::io::Result<()> {
    s.set_nonblocking(false)?;
    s.set_read_timeout(Some(Duration::from_secs(1)))?;
    let mut buf = [0u8; 1024];
    let _ = s.read(&mut buf)?; // any path gets the metrics
    write!(
        s,
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n\
         Content-Length: {}\r\n\r\n{text}",
        text.len()
    )
}

// Prometheus's text format: one line per counter, labels in braces.
fn metrics(ebpf: &Ebpf, cfg: &Config, alerts: u64) -> anyhow::Result<String> {
    let mut o = String::new();
    let cost: PerCpuArray<&MapData, Cost> =
        PerCpuArray::try_from(ebpf.map("COST").unwrap())?;
    let names: Vec<&str> = ENDPOINTS.iter().copied().chain(["none"]).collect();
    for (i, ep) in names.iter().enumerate() {
        let v = cost.get(&(i as u32), 0)?;
        let sum = |f: fn(&Cost) -> u64| v.iter().map(f).sum::<u64>();
        for (m, f) in [
            ("requests", (|c: &Cost| c.requests) as fn(&Cost) -> u64),
            ("latency_ns", |c| c.latency_ns),
            ("cpu_ns", |c| c.cpu_ns),
            ("disk_bytes", |c| c.disk_bytes),
            ("net_tx_bytes", |c| c.net_tx),
            ("net_rx_bytes", |c| c.net_rx),
        ] {
            writeln!(o, "shopwatch_{m}_total{{endpoint=\"{ep}\"}} {}", sum(f))?;
        }
    }
    writeln!(o, "shopwatch_vcpu_hour_dollars {}", cfg.vcpu_hour_dollars)?;

    let hits: PerCpuArray<&MapData, u64> =
        PerCpuArray::try_from(ebpf.map("HITS").unwrap())?;
    for (i, hook) in HOOKS.iter().enumerate() {
        for (cpu, n) in hits.get(&(i as u32), 0)?.iter().enumerate() {
            writeln!(o, "shopwatch_hook_runs_total{{hook=\"{hook}\",\
                         cpu=\"{cpu}\"}} {n}")?;
        }
    }

    let hist: PerCpuArray<&MapData, u64> =
        PerCpuArray::try_from(ebpf.map("FSYNC_HIST").unwrap())?;
    for (w, who) in ["shop", "other"].iter().enumerate() {
        let mut cum = 0;
        for b in 0..32u32 {
            let n: u64 = hist.get(&(w as u32 * 32 + b), 0)?.iter().sum();
            cum += n;
            if n > 0 {
                let le = (1u64 << (b + 1)) - 1; // bucket b: [2^b, 2^(b+1))
                writeln!(o, "shopwatch_fsync_us_bucket{{cgroup=\"{who}\",\
                             le=\"{le}\"}} {cum}")?;
            }
        }
        writeln!(o, "shopwatch_fsync_us_count{{cgroup=\"{who}\"}} {cum}")?;
    }

    let execs: PerCpuHashMap<&MapData, [u8; 16], u64> =
        PerCpuHashMap::try_from(ebpf.map("EXECS").unwrap())?;
    for (comm, v) in execs.iter().filter_map(Result::ok) {
        let n: u64 = v.iter().sum();
        writeln!(o, "shopwatch_execs_total{{comm=\"{}\"}} {n}", cstr(&comm))?;
    }

    let clients: PerCpuHashMap<&MapData, u32, Client> =
        PerCpuHashMap::try_from(ebpf.map("CLIENTS").unwrap())?;
    for (addr, v) in clients.iter().filter_map(Result::ok) {
        let a = Ipv4Addr::from(u32::from_be(addr));
        let sum = |f: fn(&Client) -> u64| v.iter().map(f).sum::<u64>();
        writeln!(o, "shopwatch_client_requests_total{{addr=\"{a}\"}} {}",
                 sum(|c| c.requests))?;
        writeln!(o, "shopwatch_client_blocked_total{{addr=\"{a}\"}} {}",
                 sum(|c| c.blocked))?;
        writeln!(o, "shopwatch_client_bytes_out_total{{addr=\"{a}\"}} {}",
                 sum(|c| c.bytes_out))?;
    }
    writeln!(o, "shopwatch_honeytoken_alerts_total {alerts}")?;
    Ok(o)
}

// rustc 1.100 mangles shop_backend::checkout as
// _RNvCs<crate hash>_12shop_backend8checkout (v0 mangling).
fn rust_fn(bin: &str, name: &str) -> anyhow::Result<String> {
    let data = std::fs::read(bin).context("shop-binary")?;
    let file = object::File::parse(&*data)?;
    let tail = format!("_12shop_backend{}{name}", name.len());
    file.symbols()
        .filter_map(|s| s.name().ok())
        .find(|n| n.starts_with("_RNvCs") && n.ends_with(&tail))
        .map(str::to_string)
        .ok_or_else(|| anyhow!("shop_backend::{name} not in {bin}"))
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}
