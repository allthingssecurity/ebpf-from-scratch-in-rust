// Loads the kernel half, waits, then prints the counts it collected.
use aya::{maps::HashMap, programs::TracePoint, Ebpf};
use std::{thread, time::Duration};

fn main() -> anyhow::Result<()> {
    let arg = std::env::args().nth(1);
    let secs = arg.and_then(|s| s.parse().ok()).unwrap_or(5);

    // The object file built by hello-ebpf, embedded in this binary.
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/hello"
    )))?;
    let prog: &mut TracePoint =
        ebpf.program_mut("count_exec").unwrap().try_into()?;
    prog.load()?; // the verifier runs here
    // sched_process_exec fires once per successful exec, on every CPU. (The
    // syscalls/sys_enter_execve tracepoint missed execs on CPU 1 of our VM.)
    prog.attach("sched", "sched_process_exec")?;

    println!("counting program starts for {secs} seconds...");
    thread::sleep(Duration::from_secs(secs));

    let execs: HashMap<_, [u8; 16], u64> =
        HashMap::try_from(ebpf.map("EXECS").unwrap())?;
    let mut rows: Vec<_> = execs.iter().filter_map(Result::ok).collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1));
    for (comm, n) in rows {
        let name = String::from_utf8_lossy(&comm);
        println!("{:<16} {n}", name.trim_end_matches('\0'));
    }
    Ok(())
}
