// Per-endpoint latency of the shop: loads reqlat-ebpf, attaches it to the
// shop-backend binary, and prints percentiles after SECONDS.
use anyhow::{anyhow, Context};
use aya::{
    maps::RingBuf,
    programs::uprobe::{
        UProbe, UProbeAttachLocation, UProbeAttachPoint, UProbeScope,
    },
    Ebpf,
};
use object::{Object, ObjectSymbol};
use std::{
    thread,
    time::{Duration, Instant},
};

const BIN: &str = "/usr/local/bin/shop-backend";
const ENDPOINTS: [&str; 4] = ["products", "search", "add_to_cart", "checkout"];

// Same layout as Event in reqlat-ebpf.
#[repr(C)]
struct Event {
    endpoint: u32,
    cpu: u32,
    total_ns: u64,
    inner_ns: u64,
}

// rustc 1.100 mangles shop_backend::checkout as
// _RNvCs<crate hash>_12shop_backend8checkout (v0 mangling).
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

fn uprobe<'a>(
    ebpf: &'a mut Ebpf,
    name: &str,
) -> anyhow::Result<&'a mut UProbe> {
    let p: &mut UProbe =
        ebpf.program_mut(name).context("no program")?.try_into()?;
    p.load()?;
    Ok(p)
}

fn main() -> anyhow::Result<()> {
    let secs =
        std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/reqlat"
    )))?;

    let handle = rust_fn(BIN, "shop_backend", "handle")?;
    let names = ENDPOINTS
        .iter()
        .map(|e| rust_fn(BIN, "shop_backend", e))
        .collect::<anyhow::Result<Vec<_>>>()?;
    // One attach point per handler; the cookie tells the program which.
    let points: Vec<UProbeAttachPoint> = names
        .iter()
        .enumerate()
        .map(|(i, n)| UProbeAttachPoint {
            location: UProbeAttachLocation::Symbol(n),
            cookie: Some(i as u64 + 1),
        })
        .collect();
    let all = UProbeScope::AllProcesses;
    uprobe(&mut ebpf, "handle_enter")?.attach([handle.as_str()], BIN, all)?;
    uprobe(&mut ebpf, "handle_exit")?.attach([handle.as_str()], BIN, all)?;
    uprobe(&mut ebpf, "endpoint_enter")?.attach(&points, BIN, all)?;
    uprobe(&mut ebpf, "endpoint_exit")?.attach(&points, BIN, all)?;
    println!("tracing shop-backend requests for {secs} s...");

    let mut ring =
        RingBuf::try_from(ebpf.map_mut("EVENTS").context("no map")?)?;
    // Per endpoint: (total ms, inner ms) for each request; events per CPU.
    let mut lat: Vec<Vec<(f64, f64)>> = vec![Vec::new(); 4];
    let mut per_cpu = [0u64; 2];
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        while let Some(item) = ring.next() {
            let e = unsafe { (item.as_ptr() as *const Event).read_unaligned() };
            let i = (e.endpoint as usize - 1).min(3);
            lat[i].push((e.total_ns as f64 / 1e6, e.inner_ns as f64 / 1e6));
            per_cpu[(e.cpu as usize).min(1)] += 1;
        }
        thread::sleep(Duration::from_millis(50));
    }
    report(&lat, per_cpu);
    Ok(())
}

fn pct(v: &mut [f64], p: f64) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v.get(((v.len() as f64 * p) as usize).min(v.len().saturating_sub(1)))
        .copied()
        .unwrap_or(0.0)
}

fn report(lat: &[Vec<(f64, f64)>], per_cpu: [u64; 2]) {
    println!(
        "{:<12} {:>6} {:>9} {:>9} {:>9} {:>9}",
        "endpoint", "count", "p50 ms", "p99 ms", "in fn p50", "in fn p99"
    );
    for (name, v) in ENDPOINTS.iter().zip(lat) {
        let mut total: Vec<f64> = v.iter().map(|x| x.0).collect();
        let mut inner: Vec<f64> = v.iter().map(|x| x.1).collect();
        println!(
            "{:<12} {:>6} {:>9.2} {:>9.2} {:>9.2} {:>9.2}",
            name,
            v.len(),
            pct(&mut total, 0.5),
            pct(&mut total, 0.99),
            pct(&mut inner, 0.5),
            pct(&mut inner, 0.99)
        );
    }
    println!("events seen on CPU 0: {}, on CPU 1: {}", per_cpu[0], per_cpu[1]);
}
