// Slow-query log for every program using the system's libsqlite3.
// Usage: sqlslow [THRESHOLD_MS] [SECONDS]
use anyhow::Context;
use aya::{
    maps::RingBuf,
    programs::uprobe::{
        UProbe, UProbeAttachLocation, UProbeAttachPoint, UProbeScope,
    },
    Ebpf, EbpfLoader,
};
use std::{
    collections::HashMap,
    thread,
    time::{Duration, Instant},
};

const LIB: &str = "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0";
const SQL_LEN: usize = 192;

// Same layout as Query in sqlslow-ebpf.
#[repr(C)]
struct Query {
    step_ns: u64,
    steps: u64,
    len: u64,
    sql: [u8; SQL_LEN],
}

fn attach(
    ebpf: &mut Ebpf,
    prog: &str,
    points: &[UProbeAttachPoint],
) -> anyhow::Result<()> {
    let p: &mut UProbe =
        ebpf.program_mut(prog).context("no program")?.try_into()?;
    p.load()?;
    p.attach(points, LIB, UProbeScope::AllProcesses)?;
    Ok(())
}

fn at(sym: &str, cookie: u64) -> UProbeAttachPoint<'_> {
    UProbeAttachPoint {
        location: UProbeAttachLocation::Symbol(sym),
        cookie: Some(cookie),
    }
}

fn main() -> anyhow::Result<()> {
    let arg = |i: usize, d: u64| {
        std::env::args().nth(i).and_then(|s| s.parse().ok()).unwrap_or(d)
    };
    let (threshold_ms, secs) = (arg(1, 10), arg(2, 10));
    let mut ebpf = EbpfLoader::new()
        .override_global("THRESHOLD_NS", &(threshold_ms * 1_000_000), true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target-ebpf/bpfel-unknown-none/release/sqlslow"
        )))?;
    attach(&mut ebpf, "prepare_enter", &[at("sqlite3_prepare_v3", 0)])?;
    attach(&mut ebpf, "prepare_exit", &[at("sqlite3_prepare_v3", 0)])?;
    attach(&mut ebpf, "step_enter", &[at("sqlite3_step", 0)])?;
    attach(&mut ebpf, "step_exit", &[at("sqlite3_step", 0)])?;
    attach(
        &mut ebpf,
        "stmt_done",
        &[at("sqlite3_reset", 1), at("sqlite3_finalize", 2)],
    )?;
    println!("tracing SQLite statements over {threshold_ms} ms, {secs} s...");

    let mut ring = RingBuf::try_from(ebpf.map_mut("SLOW").context("no map")?)?;
    // SQL text -> (runs, steps, time in ms of each run)
    let mut stats: HashMap<String, (u64, Vec<f64>)> = HashMap::new();
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        while let Some(item) = ring.next() {
            let q = unsafe { (item.as_ptr() as *const Query).read_unaligned() };
            let n = (q.len as usize).min(SQL_LEN);
            let raw = String::from_utf8_lossy(&q.sql[..n]);
            let sql = raw.split_whitespace().collect::<Vec<_>>().join(" ");
            let ms = q.step_ns as f64 / 1e6;
            if threshold_ms > 0 {
                println!("{ms:8.2} ms {:>6} steps  {sql:.60}", q.steps);
            }
            let e = stats.entry(sql).or_default();
            e.0 += q.steps;
            e.1.push(ms);
        }
        thread::sleep(Duration::from_millis(50));
    }
    summary(stats);
    Ok(())
}

fn summary(stats: HashMap<String, (u64, Vec<f64>)>) {
    let mut rows: Vec<_> = stats.into_iter().collect();
    rows.sort_by(|a, b| {
        b.1 .1.iter().sum::<f64>().total_cmp(&a.1 .1.iter().sum())
    });
    println!(
        "\n{:>5} {:>6} {:>8} {:>8} {:>9}  statement",
        "runs", "steps", "avg ms", "max ms", "total ms"
    );
    for (sql, (steps, mut ms)) in rows {
        ms.sort_by(|a, b| a.total_cmp(b));
        let total: f64 = ms.iter().sum();
        println!(
            "{:>5} {:>6} {:>8.2} {:>8.2} {:>9.1}  {sql:.44}",
            ms.len(),
            steps / ms.len() as u64,
            total / ms.len() as f64,
            ms[ms.len() - 1],
            total
        );
    }
}
