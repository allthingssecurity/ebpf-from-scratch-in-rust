// Flight recorder for the shop. Watches request p99 once a second; when it
// crosses THRESHOLD_MS, dumps the last 10 s of events kept in the kernel.
// Usage: flightrec [THRESHOLD_MS] [SECONDS] [DUMP_FILE]
use anyhow::{anyhow, Context};
use aya::{
    maps::{Array, PerCpuArray},
    programs::{
        uprobe::{
            UProbe, UProbeAttachLocation, UProbeAttachPoint, UProbeScope,
        },
        KProbe, TracePoint,
    },
    Ebpf,
};
use object::{Object, ObjectSymbol};
use std::{fmt::Write as _, thread, time::Duration};

const BIN: &str = "/usr/local/bin/shop-backend";
const ENDPOINTS: [&str; 4] = ["products", "search", "add_to_cart", "checkout"];
const SLOTS: u32 = 8192;
const WINDOW_NS: u64 = 10_000_000_000; // what a dump shows

// Same layout as Rec in flightrec-ebpf.
#[repr(C)]
#[derive(Clone, Copy)]
struct Rec {
    ts: u64,
    dur_ns: u64,
    tid: u32,
    kind: u16,
    endpoint: u16,
    comm: [u8; 16],
}
unsafe impl aya::Pod for Rec {}

fn rust_fn(bin: &str, krate: &str, name: &str) -> anyhow::Result<String> {
    let data = std::fs::read(bin)?;
    let file = object::File::parse(&*data)?;
    let tail = format!("_{}{krate}{}{name}", krate.len(), name.len());
    file.symbols()
        .filter_map(|s| s.name().ok())
        .find(|n| n.starts_with("_RNvCs") && n.ends_with(&tail))
        .map(str::to_string)
        .ok_or_else(|| anyhow!("{krate}::{name} not in {bin} (inlined?)"))
}

// CLOCK_MONOTONIC, the clock bpf_ktime_get_ns() reads.
fn now_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

fn attach_all(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    let handle = rust_fn(BIN, "shop_backend", "handle")?;
    let names = ENDPOINTS
        .iter()
        .map(|e| rust_fn(BIN, "shop_backend", e))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let points: Vec<UProbeAttachPoint> = names
        .iter()
        .enumerate()
        .map(|(i, n)| UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(n),
            cookie: Some(i as u64 + 1),
        })
        .collect();
    for (prog, pts) in [
        ("handle_enter", vec![UProbeAttachPoint::from(handle.as_str())]),
        ("handle_exit", vec![UProbeAttachPoint::from(handle.as_str())]),
        ("endpoint_enter", points),
    ] {
        let p: &mut UProbe =
            ebpf.program_mut(prog).context(prog)?.try_into()?;
        p.load()?;
        p.attach(&pts, BIN, UProbeScope::AllProcesses)?;
    }
    for prog in ["fsync_enter", "fsync_exit"] {
        let p: &mut KProbe =
            ebpf.program_mut(prog).context(prog)?.try_into()?;
        p.load()?;
        p.attach("do_fsync", 0)?;
    }
    let p: &mut TracePoint =
        ebpf.program_mut("exec").context("exec")?.try_into()?;
    p.load()?;
    p.attach("sched", "sched_process_exec")?;
    Ok(())
}

// Smallest log2 bucket below which 99% of the window's requests fall.
fn p99_bucket(counts: &[u64]) -> Option<usize> {
    let n: u64 = counts.iter().sum();
    let mut seen = 0;
    for (b, c) in counts.iter().enumerate() {
        seen += c;
        if n > 0 && seen * 100 >= n * 99 {
            return Some(b);
        }
    }
    None
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let threshold_ms: u64 =
        args.get(1).and_then(|s| s.parse().ok()).unwrap_or(250);
    let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
    let dump_file = args.get(3).cloned().unwrap_or("flightrec-dump.txt".into());
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/flightrec"
    )))?;
    attach_all(&mut ebpf)?;
    println!("recording; dump when p99 of a second >= {threshold_ms} ms");

    let mut prev = [0u64; 32];
    let mut dumped = false;
    for t in 1..=secs {
        thread::sleep(Duration::from_secs(1));
        let lat: PerCpuArray<_, u64> =
            PerCpuArray::try_from(ebpf.map("LAT").unwrap())?;
        let mut window = [0u64; 32];
        for b in 0..32 {
            let total: u64 = lat.get(&(b as u32), 0)?.iter().sum();
            window[b] = total - prev[b];
            prev[b] = total;
        }
        let n: u64 = window.iter().sum();
        let Some(b) = p99_bucket(&window) else { continue };
        let (lo, hi) = ((1u64 << b) / 1000, (2u64 << b) / 1000);
        println!("t={t:>3}s {n:>4} requests  p99 in [{lo}, {hi}) ms");
        if lo >= threshold_ms && !dumped {
            dump(&mut ebpf, &dump_file)?;
            dumped = true; // one dump per run is enough for the book
        }
    }
    Ok(())
}

// Read every slot of every CPU's ring, keep the last 10 s, write them out
// in time order, and print a per-second summary.
fn dump(ebpf: &mut Ebpf, path: &str) -> anyhow::Result<()> {
    let mut paused: Array<_, u32> =
        Array::try_from(ebpf.map_mut("PAUSED").unwrap())?;
    paused.set(0, &1, 0)?; // stop writers so we read a consistent ring
    let t_dump = now_ns();
    let ring: PerCpuArray<_, Rec> =
        PerCpuArray::try_from(ebpf.map("RING").unwrap())?;
    let mut recs: Vec<(usize, Rec)> = Vec::new();
    for i in 0..SLOTS {
        for (cpu, r) in ring.get(&i, 0)?.iter().enumerate() {
            if r.ts != 0 && r.ts + WINDOW_NS >= t_dump {
                recs.push((cpu, *r));
            }
        }
    }
    let mut paused: Array<_, u32> =
        Array::try_from(ebpf.map_mut("PAUSED").unwrap())?;
    paused.set(0, &0, 0)?;
    recs.sort_by_key(|(_, r)| r.ts);

    let mut out = String::new();
    // Per second before the dump: requests, slowest, fsyncs, slowest, execs.
    let mut sec = vec![(0u32, 0f64, 0u32, 0f64, String::new()); 10];
    for (cpu, r) in &recs {
        let ago = (t_dump - r.ts) as f64 / 1e9;
        let ms = r.dur_ns as f64 / 1e6;
        let comm = String::from_utf8_lossy(&r.comm);
        let comm = comm.trim_end_matches('\0');
        let s = &mut sec[(ago as usize).min(9)];
        let what = match r.kind {
            1 => {
                (s.0, s.1) = (s.0 + 1, s.1.max(ms));
                format!(
                    "request {:<11} {ms:8.2} ms",
                    ENDPOINTS[r.endpoint as usize - 1]
                )
            }
            2 => {
                (s.2, s.3) = (s.2 + 1, s.3.max(ms));
                format!("fsync               {ms:8.2} ms")
            }
            _ => {
                write!(s.4, " {comm}")?;
                "exec".to_string()
            }
        };
        writeln!(
            out,
            "-{ago:6.3} s  cpu{cpu}  {:<16} {:>7}  {what}",
            comm, r.tid
        )?;
    }
    std::fs::write(path, out)?;
    println!("dumped {} events from the last 10 s to {path}", recs.len());
    println!(
        "{:>9} {:>5} {:>8} {:>6} {:>8}  execs",
        "seconds", "reqs", "max ms", "fsyncs", "max ms"
    );
    for (i, s) in sec.iter().enumerate().rev() {
        println!(
            "{:>9} {:>5} {:>8.1} {:>6} {:>8.1} {}",
            format!("-{}..-{}", i + 1, i),
            s.0,
            s.1,
            s.2,
            s.3,
            s.4
        );
    }
    Ok(())
}
