// Sampling profiler: N samples per second on every CPU, kernel and user
// stacks, written as folded stacks for flamegraph.pl.
// Usage: cpuprof [HZ] [SECONDS] [OUT.folded]
use anyhow::Context;
use aya::{
    maps::{PerCpuHashMap, StackTraceMap},
    programs::perf_event::{
        PerfEvent, PerfEventConfig, PerfEventScope, SamplePolicy, SoftwareEvent,
    },
    util::online_cpus,
    Ebpf,
};
use blazesym::symbolize::{
    source::{Kernel, Process, Source},
    Input, Symbolizer,
};
use std::{collections::HashMap, fmt::Write as _, thread, time::Duration};

// Same layout as Key in cpuprof-ebpf.
#[repr(C)]
#[derive(Clone, Copy)]
struct Key {
    pid: u32,
    kstack: i32,
    ustack: i32,
    _pad: u32,
    comm: [u8; 16],
}
unsafe impl aya::Pod for Key {}

fn main() -> anyhow::Result<()> {
    let arg = |i: usize| std::env::args().nth(i);
    let hz: u64 = arg(1).and_then(|s| s.parse().ok()).unwrap_or(49);
    let secs: u64 = arg(2).and_then(|s| s.parse().ok()).unwrap_or(10);
    let out = arg(3).unwrap_or("cpuprof.folded".into());
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/cpuprof"
    )))?;
    let prog: &mut PerfEvent =
        ebpf.program_mut("sample").context("sample")?.try_into()?;
    prog.load()?;
    // Ask the kernel to count the program's runs and time (until dropped).
    let _stats = aya::sys::enable_stats(aya::sys::Stats::RunTime)?;
    // One software clock per CPU: e2 VMs expose no hardware PMU to guests.
    for cpu in online_cpus().map_err(|(_, e)| e)? {
        prog.attach(
            PerfEventConfig::Software(SoftwareEvent::CpuClock),
            PerfEventScope::AllProcessesOneCpu { cpu },
            SamplePolicy::Frequency(hz),
            false,
        )?;
    }
    println!("sampling all CPUs at {hz} Hz for {secs} s...");
    thread::sleep(Duration::from_secs(secs));
    let info = prog.info()?;
    let (runs, t) = (info.run_count(), info.run_time());
    println!("sample() ran {runs} times, {:.0} ns each, {:.1} ms in all",
             t.as_nanos() as f64 / runs.max(1) as f64, t.as_secs_f64() * 1e3);
    prog.unload()?; // stop sampling (detaches every link) before we read
    let stacks =
        StackTraceMap::try_from(ebpf.map("STACKS").context("STACKS")?)?;
    let counts: PerCpuHashMap<_, Key, u64> =
        PerCpuHashMap::try_from(ebpf.map("COUNTS").context("COUNTS")?)?;
    fold(&stacks, &counts, &out)
}

// Writes one line per distinct stack, root first:
//   comm;main;handle;search;score 123
// and prints the functions that were on top of the stack most often.
fn fold(
    stacks: &StackTraceMap<&aya::maps::MapData>,
    counts: &PerCpuHashMap<&aya::maps::MapData, Key, u64>,
    out: &str,
) -> anyhow::Result<()> {
    let sym = Symbolizer::builder().enable_inlined_fns(true).build();
    let kernel = Source::Kernel(Kernel::default());
    let mut folded: HashMap<String, u64> = HashMap::new();
    let mut leaf: HashMap<String, u64> = HashMap::new();
    let (mut total, mut no_user) = (0u64, 0u64);
    for item in counts.iter() {
        let (key, per_cpu) = item?;
        let n: u64 = per_cpu.iter().sum();
        let comm = String::from_utf8_lossy(&key.comm)
            .trim_end_matches('\0')
            .to_string();
        let mut frames = vec![comm.clone()];
        if key.ustack >= 0 {
            let src = Source::Process(Process::new(key.pid.into()));
            // A process that has exited since the sample has no maps left
            // to read; keep the sample, without names.
            let user = names(&sym, &src, stacks, key.ustack, "");
            frames.extend(user.unwrap_or_else(|_| vec!["[exited]".into()]));
        } else {
            no_user += n; // a kernel thread, or the user stack walk failed
        }
        if key.kstack >= 0 {
            frames.extend(names(&sym, &kernel, stacks, key.kstack, "_[k]")?);
        }
        *leaf.entry(frames.last().unwrap().clone()).or_default() += n;
        *folded.entry(frames.join(";")).or_default() += n;
        total += n;
    }
    let mut text = String::new();
    for (stack, n) in &folded {
        writeln!(text, "{stack} {n}")?;
    }
    std::fs::write(out, text)?;
    println!(
        "{total} samples, {} distinct stacks, written to {out}",
        folded.len()
    );
    println!("{no_user} samples had no user stack");
    let mut top: Vec<_> = leaf.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1));
    println!("{:>7} {:>6}  on top of the stack", "samples", "%");
    for (f, n) in top.iter().take(12) {
        println!("{n:>7} {:>5.1}%  {f:.64}", *n as f64 * 100.0 / total as f64);
    }
    Ok(())
}

// Function names for one stack, root first. A frame inlined into another
// becomes its own entry, so iterator closures show up under their caller.
fn names(
    sym: &Symbolizer,
    src: &Source,
    stacks: &StackTraceMap<&aya::maps::MapData>,
    id: i32,
    suffix: &str,
) -> anyhow::Result<Vec<String>> {
    let trace = stacks.get(&(id as u32), 0)?;
    // Frames are leaf first. All but the leaf are return addresses, one
    // past the call; step back one byte so we land inside the call.
    let addrs: Vec<u64> = trace
        .frames()
        .iter()
        .enumerate()
        .map(|(i, f)| if i == 0 { f.ip } else { f.ip - 1 })
        .collect();
    let mut out = Vec::new();
    let syms = sym.symbolize(src, Input::AbsAddr(&addrs))?;
    for (s, addr) in syms.iter().zip(&addrs).rev() {
        match s.as_sym() {
            Some(s) => {
                // The function the address is in, then what was inlined
                // into it at that spot, outermost first.
                out.push(format!("{}{suffix}", s.name));
                for f in s.inlined.iter() {
                    out.push(format!("{}{suffix}", f.name));
                }
            }
            None => out.push(format!("{addr:#x}{suffix}")),
        }
    }
    Ok(out)
}
