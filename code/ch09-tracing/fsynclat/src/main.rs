// fsync latency histograms, for the shop and for everything else.
use anyhow::Context;
use aya::{maps::PerCpuArray, programs::KProbe, EbpfLoader};
use std::{os::unix::fs::MetadataExt, thread, time::Duration};

const CGROUP: &str = "/sys/fs/cgroup/shop.slice/shop-backend.service";
const BUCKETS: u32 = 32;

fn main() -> anyhow::Result<()> {
    let secs =
        std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(10);
    // On cgroup v2 a cgroup's id is the inode number of its directory.
    let shop: u64 = std::fs::metadata(CGROUP).context(CGROUP)?.ino();
    let mut ebpf = EbpfLoader::new()
        .override_global("SHOP_CGROUP", &shop, true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target-ebpf/bpfel-unknown-none/release/fsynclat"
        )))?;
    for name in ["fsync_enter", "fsync_exit"] {
        let p: &mut KProbe =
            ebpf.program_mut(name).context(name)?.try_into()?;
        p.load()?;
        p.attach("do_fsync", 0)?;
    }
    println!("tracing fsync latency for {secs} s (shop cgroup id {shop})...");
    thread::sleep(Duration::from_secs(secs));

    let hist: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.map("HIST").unwrap())?;
    for (who, title) in ["shop-backend", "everything else"].iter().enumerate() {
        // Add up the per-CPU copies of each bucket.
        let counts: Vec<u64> = (0..BUCKETS)
            .map(|b| {
                hist.get(&(who as u32 * BUCKETS + b), 0).map(|v| v.iter().sum())
            })
            .collect::<Result<_, _>>()?;
        print_hist(title, &counts);
    }
    Ok(())
}

// The same layout as BCC's biolatency, so the two can be compared.
fn print_hist(title: &str, counts: &[u64]) {
    let total: u64 = counts.iter().sum();
    println!("\n{title}: {total} fsyncs");
    let (Some(lo), Some(hi)) = (
        counts.iter().position(|&c| c > 0),
        counts.iter().rposition(|&c| c > 0),
    ) else {
        return;
    };
    let max = *counts.iter().max().unwrap();
    println!("{:>10} -> {:<10} : {:<8} |{:<40}|", "usecs", "", "count", "");
    for b in lo..=hi {
        let (from, to) =
            (if b == 0 { 0 } else { 1u64 << b }, (1u64 << (b + 1)) - 1);
        let bar = "*".repeat((counts[b] * 40).div_ceil(max) as usize);
        println!("{from:>10} -> {to:<10} : {:<8} |{bar:<40}|", counts[b]);
    }
}
