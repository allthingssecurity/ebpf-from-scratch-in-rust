// Attaches scribble to show() in one running scribble-target process, for
// a few seconds. Usage: scribble PID TARGET_BINARY [SECONDS]
use anyhow::Context;
use aya::programs::{uprobe::UProbeScope, UProbe};
use aya::Ebpf;
use std::{num::NonZeroU32, thread, time::Duration};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let pid: u32 = args.get(1).context("usage: scribble PID BIN")?.parse()?;
    let bin = args.get(2).context("usage: scribble PID BIN")?;
    let secs = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(3);
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/scribble"
    )))?;
    let prog: &mut UProbe =
        ebpf.program_mut("scribble").unwrap().try_into()?;
    prog.load()?; // the kernel prints its warning here
    // Only this one process: the probe never fires anywhere else.
    let scope = UProbeScope::OneProcess(NonZeroU32::new(pid).unwrap());
    prog.attach(["show"], bin, scope)?;
    println!("scribble: attached to show() in pid {pid} for {secs} s");
    thread::sleep(Duration::from_secs(secs));
    println!("scribble: detached");
    Ok(())
}
