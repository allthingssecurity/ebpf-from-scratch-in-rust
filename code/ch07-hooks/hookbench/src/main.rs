// Attaches one hook, runs a command under it, then reports how often the
// program ran (per CPU) and what the kernel's own statistics say it cost.
// Usage: hookbench KIND TARGET -- COMMAND [ARGS...]
//   kprobe|kretprobe|fentry|fexit  TARGET = kernel function
//   tracepoint                     TARGET = category/name
//   raw_tp|tp_btf                  TARGET = tracepoint name (sys_enter)
//   uprobe|uretprobe               TARGET = /path/to/file:symbol
//   perf_event                     TARGET = samples per second per CPU
//   none                           attach nothing (the baseline)
use anyhow::{bail, Context};
use aya::{
    maps::PerCpuArray,
    programs::{
        perf_event::{
            PerfEventConfig, PerfEventScope, SamplePolicy, SoftwareEvent,
        },
        uprobe::UProbeScope,
        BtfTracePoint, FEntry, FExit, KProbe, PerfEvent, RawTracePoint,
        TracePoint, UProbe,
    },
    sys::{enable_stats, Stats},
    util::online_cpus,
    Btf, Ebpf,
};
use std::process::Command;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let sep = args.iter().position(|a| a == "--").context("missing --")?;
    let (kind, target) = (args[1].as_str(), args[2].as_str());
    let cmd = &args[sep + 1..];

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/hookbench"
    )))?;
    let name = format!("on_{kind}");
    if kind != "none" {
        attach(&mut ebpf, kind, &name, target)?;
    }
    // BPF_ENABLE_STATS: the kernel times every run while we hold this fd.
    // Timing has a cost of its own, so NOSTATS=1 leaves it off.
    let _stats = match std::env::var_os("NOSTATS") {
        Some(_) => None,
        None => Some(enable_stats(Stats::RunTime)?),
    };
    eprintln!("hookbench: {kind} {target} attached");

    let status = Command::new(&cmd[0]).args(&cmd[1..]).status()?;
    if !status.success() {
        bail!("{} failed: {status}", cmd[0]);
    }
    let hits: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.map("HITS").unwrap())?;
    let per_cpu = hits.get(&0, 0)?;
    let shown: Vec<String> = per_cpu
        .iter()
        .enumerate()
        .map(|(c, n)| format!("cpu{c} {n}"))
        .collect();
    let total: u64 = per_cpu.iter().sum();
    println!("hits: {total} ({})", shown.join(", "));
    if let Some(p) = ebpf.program(&name) {
        let info = p.info()?;
        let (cnt, ns) = (info.run_count(), info.run_time().as_nanos());
        let avg = if cnt > 0 { ns as f64 / cnt as f64 } else { 0.0 };
        println!("bpf_stats: run_cnt {cnt} run_time_ns {ns} ({avg:.1} ns/run)");
    }
    Ok(())
}

fn attach(
    ebpf: &mut Ebpf,
    kind: &str,
    name: &str,
    target: &str,
) -> anyhow::Result<()> {
    let prog = ebpf.program_mut(name).with_context(|| format!("no {name}"))?;
    match kind {
        "kprobe" | "kretprobe" => {
            let p: &mut KProbe = prog.try_into()?;
            p.load()?;
            p.attach(target, 0)?;
        }
        "fentry" => {
            let p: &mut FEntry = prog.try_into()?;
            p.load(target, &Btf::from_sys_fs()?)?;
            p.attach()?;
        }
        "fexit" => {
            let p: &mut FExit = prog.try_into()?;
            p.load(target, &Btf::from_sys_fs()?)?;
            p.attach()?;
        }
        "tracepoint" => {
            let (cat, tp) = target.split_once('/').context("category/name")?;
            let p: &mut TracePoint = prog.try_into()?;
            p.load()?;
            p.attach(cat, tp)?;
        }
        "raw_tp" => {
            let p: &mut RawTracePoint = prog.try_into()?;
            p.load()?;
            p.attach(target)?;
        }
        "tp_btf" => {
            let p: &mut BtfTracePoint = prog.try_into()?;
            p.load(target, &Btf::from_sys_fs()?)?;
            p.attach()?;
        }
        "uprobe" | "uretprobe" => {
            let (file, sym) = target.rsplit_once(':').context("file:symbol")?;
            let p: &mut UProbe = prog.try_into()?;
            p.load()?;
            p.attach([sym], file, UProbeScope::AllProcesses)?;
        }
        "perf_event" => {
            let hz: u64 = target.parse()?;
            let p: &mut PerfEvent = prog.try_into()?;
            p.load()?;
            // A sampling event is per CPU: open one on every CPU.
            for cpu in online_cpus().map_err(|(_, e)| e)? {
                p.attach(
                    PerfEventConfig::Software(SoftwareEvent::CpuClock),
                    PerfEventScope::AllProcessesOneCpu { cpu },
                    SamplePolicy::Frequency(hz),
                    false,
                )?;
            }
        }
        _ => bail!("unknown hook kind {kind}"),
    }
    Ok(())
}
