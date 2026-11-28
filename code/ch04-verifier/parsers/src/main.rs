// Chapter 4's loader. Tries every program in the parsers object on its own,
// prints what the verifier said, and runs the good parser on test packets
// and on the loopback interface.
// Usage: parsers check [NAME...]     load, print the verdicts and logs
//        parsers test               BPF_PROG_TEST_RUN on hand-made packets
//        parsers lo SECONDS         attach hdrparse to lo, then print counts
use anyhow::{bail, Context};
use aya::{
    maps::{HashMap, MapData, PerCpuArray},
    programs::{ProgramError, TestRun, TestRunOptions, Xdp, XdpMode},
    Ebpf, EbpfLoader, VerifierLogLevel,
};
use std::{thread, time::Duration};

mod packets;

const SLOTS: [&str; 6] = ["packets", "tcp", "syn+mss", "GET", "POST", "mss"];

fn object() -> anyhow::Result<Ebpf> {
    let bytes = aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/parsers"
    ));
    // Level 1 (the default) logs each instruction only on failure; STATS
    // adds the "processed N insns" line.
    let level = VerifierLogLevel::DEBUG | VerifierLogLevel::STATS;
    Ok(EbpfLoader::new().verifier_log_level(level).load(bytes)?)
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("check") => check(&args[1..]),
        Some("test") => test(),
        Some("lo") => lo(args.get(1).map_or(Ok(10), |s| s.parse())?),
        _ => bail!("usage: parsers check [NAME...] | test | lo SECONDS"),
    }
}

/// Load each program and report. Full logs go to out/log-NAME.txt.
fn check(only: &[String]) -> anyhow::Result<()> {
    let mut ebpf = object()?;
    std::fs::create_dir_all("out")?;
    let mut names: Vec<String> =
        ebpf.programs().map(|(n, _)| n.to_string()).collect();
    names.sort();
    for name in names {
        if !only.is_empty() && !only.contains(&name) {
            continue;
        }
        let prog: &mut Xdp = ebpf.program_mut(&name).unwrap().try_into()?;
        match prog.load() {
            Ok(()) => {
                let info = prog.info()?;
                println!(
                    "{name:<11} accepted: {} insns verified, {} B xlated",
                    info.verified_instruction_count().unwrap_or(0),
                    info.size_translated().unwrap_or(0)
                );
            }
            Err(ProgramError::LoadError { io_error, verifier_log }) => {
                let log = verifier_log.to_string();
                std::fs::write(format!("out/log-{name}.txt"), &log)?;
                println!("{name:<11} rejected: {io_error}");
                // The cause is in the last lines; the stats line is last.
                let lines: Vec<&str> = log.lines().collect();
                for l in &lines[lines.len().saturating_sub(4)..] {
                    println!("    | {l}");
                }
            }
            Err(e) => println!("{name:<11} error: {e}"),
        }
    }
    Ok(())
}

/// The counters, summed over CPUs (the last MSS: the largest seen).
fn counts(ebpf: &Ebpf) -> anyhow::Result<Vec<u64>> {
    let a: PerCpuArray<&MapData, u64> =
        PerCpuArray::try_from(ebpf.map("COUNTS").unwrap())?;
    let mut out = vec![];
    for i in 0..SLOTS.len() as u32 {
        let v = a.get(&i, 0)?;
        out.push(if i == 5 { v.iter().max().copied().unwrap_or(0) }
                 else { v.iter().sum() });
    }
    Ok(out)
}

fn print_counts(ebpf: &Ebpf) -> anyhow::Result<()> {
    for (name, n) in SLOTS.iter().zip(counts(ebpf)?) {
        print!("{name}={n} ");
    }
    println!();
    Ok(())
}

/// Run hdrparse on hand-made frames, including malformed ones.
fn test() -> anyhow::Result<()> {
    let mut ebpf = object()?;
    let prog: &mut Xdp = ebpf.program_mut("hdrparse").unwrap().try_into()?;
    prog.load()?;
    for (what, frame) in packets::all() {
        let prog: &mut Xdp = ebpf.program_mut("hdrparse").unwrap().try_into()?;
        let opts = TestRunOptions {
            data_in: Some(&frame[..]),
            ..Default::default()
        };
        let r = prog.test_run(opts).context(what)?;
        print!("{what:<23} {:>3} B ", frame.len());
        if r.return_value != 2 {
            print!("(returned {}) ", r.return_value);
        }
        print_counts(&ebpf)?;
    }
    Ok(())
}

/// Attach hdrparse to lo (generic XDP; lo has no driver mode) for a while.
fn lo(secs: u64) -> anyhow::Result<()> {
    let mut ebpf = object()?;
    let prog: &mut Xdp = ebpf.program_mut("hdrparse").unwrap().try_into()?;
    prog.load()?;
    prog.attach(c"lo", XdpMode::Skb).context("attach to lo")?;
    println!("hdrparse attached to lo for {secs} s");
    thread::sleep(Duration::from_secs(secs));
    print_counts(&ebpf)?;
    let ports: HashMap<&MapData, u16, u64> =
        HashMap::try_from(ebpf.map("PORTS").unwrap())?;
    let mut rows: Vec<(u16, u64)> =
        ports.iter().filter_map(Result::ok).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    for (port, n) in rows.iter().take(6) {
        println!("  dport {port:>5}  {n:>8} packets");
    }
    Ok(())
}
