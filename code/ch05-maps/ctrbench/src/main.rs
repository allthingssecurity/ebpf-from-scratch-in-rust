// Counts getppid() calls made by two threads pinned to CPU 0 and CPU 1,
// three ways, and compares each count with the number of calls. The modes
// take turns in short rounds, because the e2 VM's shared CPUs slow down
// and speed up on their own; the minimum and median over rounds are fair.
// Usage: ctrbench CALLS_PER_CPU ROUNDS
use aya::{
    maps::{Array, PerCpuArray},
    programs::KProbe,
    sys::{enable_stats, Stats},
    EbpfLoader,
};
use std::time::Instant;

const MODES: [&str; 4] = ["none", "plain", "atomic", "percpu"];

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let calls: u64 =
        args.get(1).and_then(|s| s.parse().ok()).unwrap_or(500_000);
    let rounds: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10);

    let mut ebpf = EbpfLoader::new()
        .override_global("TGID", &std::process::id(), true)
        .load(aya::include_bytes_aligned!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target-ebpf/bpfel-unknown-none/release/ctrbench"
        )))?;
    // Run-time statistics stay on while this fd is open.
    let _stats = enable_stats(Stats::RunTime)?;
    for m in &MODES[1..] {
        let prog: &mut KProbe =
            ebpf.program_mut(&format!("count_{m}")).unwrap().try_into()?;
        prog.load()?;
    }

    // Per mode: ns per call, ns per program run (one entry per round),
    // and the total number of counts lost.
    let mut wall = vec![Vec::new(); 4];
    let mut run = vec![Vec::new(); 4];
    let mut lost = [0u64; 4];
    for _ in 0..rounds {
        for (i, m) in MODES.iter().enumerate() {
            let before = counted(&ebpf, m)?;
            let mut link = None;
            let (mut t0, mut n0) = (0, 0);
            if i > 0 {
                let name = format!("count_{m}");
                let prog: &mut KProbe =
                    ebpf.program_mut(&name).unwrap().try_into()?;
                link = Some(prog.attach("__x64_sys_getppid", 0)?);
                let info = prog.info()?;
                (t0, n0) = (info.run_time().as_nanos(), info.run_count());
            }
            let t = Instant::now();
            let threads: Vec<_> = (0..2)
                .map(|cpu| std::thread::spawn(move || hammer(cpu, calls)))
                .collect();
            threads.into_iter().for_each(|t| t.join().unwrap());
            wall[i].push(t.elapsed().as_nanos() as f64 / calls as f64);
            if let Some(link) = link {
                let name = format!("count_{m}");
                let prog: &mut KProbe =
                    ebpf.program_mut(&name).unwrap().try_into()?;
                let info = prog.info()?;
                let ns = (info.run_time().as_nanos() - t0) as f64;
                run[i].push(ns / (info.run_count() - n0) as f64);
                prog.detach(link)?;
                lost[i] += 2 * calls - (counted(&ebpf, m)? - before);
            }
        }
    }

    println!("{} rounds of {} calls on each of 2 CPUs", rounds, calls);
    println!("{:<7} {:>10} {:>10} {:>10} {:>10} {:>9}",
             "mode", "call min", "call med", "prog min", "prog med", "lost");
    for (i, m) in MODES.iter().enumerate() {
        let (pmin, pmed) = if i > 0 { stats(&mut run[i]) } else { (0.0, 0.0) };
        let (wmin, wmed) = stats(&mut wall[i]);
        println!("{m:<7} {wmin:>10.0} {wmed:>10.0} {pmin:>10.1} {pmed:>10.1} \
                  {:>9}", lost[i]);
    }
    println!("(ns per getppid call; ns per program run; lost of {})",
             2 * calls * rounds as u64);
    Ok(())
}

fn counted(ebpf: &aya::Ebpf, mode: &str) -> anyhow::Result<u64> {
    Ok(match mode {
        "percpu" => {
            let m: PerCpuArray<_, u64> =
                PerCpuArray::try_from(ebpf.map("PERCPU").unwrap())?;
            m.get(&0, 0)?.iter().sum()
        }
        _ => {
            let m: Array<_, u64> =
                Array::try_from(ebpf.map("SHARED").unwrap())?;
            m.get(&0, 0)?
        }
    })
}

fn stats(v: &mut [f64]) -> (f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (v[0], v[v.len() / 2])
}

// Pin this thread to one CPU and call getppid() as fast as possible.
fn hammer(cpu: usize, calls: u64) {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set);
        for _ in 0..calls {
            libc::syscall(libc::SYS_getppid);
        }
    }
}
