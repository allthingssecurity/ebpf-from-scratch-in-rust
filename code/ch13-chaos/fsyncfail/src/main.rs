// Loads fsyncfail, points it at one cgroup, waits, prints what it did.
// Usage: fsyncfail CGROUP PER_1000 SECONDS [ERRNO] [FUNCTION]
//   FUNCTION replaces __x64_sys_fsync, to show what the kernel refuses.
use anyhow::{bail, Context};
use aya::{
    maps::{Array, MapData, PerCpuArray},
    programs::KProbe,
    Ebpf,
};
use std::{os::unix::fs::MetadataExt, thread, time::Duration};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        bail!("usage: fsyncfail CGROUP PER_1000 SECONDS [ERRNO] [FUNCTION]");
    }
    // A cgroup's id is the inode number of its directory in cgroupfs.
    let cgroup = std::fs::metadata(&args[1]).context("cgroup")?.ino();
    let rate: u64 = args[2].parse()?;
    let secs: u64 = args[3].parse()?;
    let errno: u64 = args.get(4).map_or(Ok(5), |s| s.parse())?;
    let first = args.get(5).map_or("__x64_sys_fsync", |s| s.as_str());

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/fsyncfail"
    )))?;
    let mut config: Array<_, u64> =
        Array::try_from(ebpf.map_mut("CONFIG").unwrap())?;
    config.set(0, &cgroup, 0)?;
    config.set(1, &rate, 0)?;
    config.set(2, &errno, 0)?;

    for (prog, func) in [
        ("fail_fsync", first),
        ("fail_fdatasync", "__x64_sys_fdatasync"),
    ] {
        let p: &mut KProbe = ebpf.program_mut(prog).unwrap().try_into()?;
        p.load()?;
        p.attach(func, 0).with_context(|| format!("attach to {func}"))?;
    }
    println!(
        "failing {rate} in 1000 fsync/fdatasync calls with errno {errno} \
         in {} (cgroup id {cgroup}) for {secs} s",
        args[1]
    );
    thread::sleep(Duration::from_secs(secs));

    let stats: PerCpuArray<&MapData, u64> =
        PerCpuArray::try_from(ebpf.map("STATS").unwrap())?;
    let sum = |i| -> anyhow::Result<u64> {
        Ok(stats.get(&i, 0)?.iter().sum())
    };
    for (i, name) in ["fsync", "fdatasync"].iter().enumerate() {
        let i = i as u32;
        println!("{name:<10} calls {:>6}  failed {:>6}",
                 sum(2 * i)?, sum(2 * i + 1)?);
    }
    Ok(())
}
