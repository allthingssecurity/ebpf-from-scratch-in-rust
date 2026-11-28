// Two threads pinned to CPU 0 and CPU 1 call getppid() as fast as they can;
// the kernel half turns each call into a 64-byte event; this thread reads
// them. Same memory for both kinds of buffer, so the comparison is fair.
// Usage: evbench ring|perf CALLS_PER_CPU KIB
use aya::{
    maps::{
        perf::{PerfEvent, PerfEventArrayBuffer},
        PerCpuArray, PerfEventArray, RingBuf,
    },
    programs::KProbe,
    util::online_cpus,
    EbpfLoader,
};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).cloned().unwrap_or("ring".into());
    let calls: u64 =
        args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1_000_000);
    let kib: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(256);

    let mut ebpf = EbpfLoader::new()
        .override_global("TGID", &std::process::id(), true)
        .map_max_entries("RING", kib * 1024)
        .load(aya::include_bytes_aligned!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../target-ebpf/bpfel-unknown-none/release/evbench"
        )))?;

    // Readers first, so no event is produced before someone can read it.
    let mut ring = None;
    let mut perf_bufs = Vec::new();
    let mut _perf_map = None; // the map's entries live as long as its fd
    if mode == "ring" {
        ring = Some(RingBuf::try_from(ebpf.take_map("RING").unwrap())?);
    } else {
        let cpus = online_cpus().map_err(|(_, e)| e)?;
        let pages = (kib as usize * 1024 / 4096) / cpus.len();
        let mut perf =
            PerfEventArray::try_from(ebpf.take_map("PERF").unwrap())?;
        for cpu in cpus {
            let buf = PerfEventArrayBuffer::open(cpu, pages)?;
            perf.set(cpu, &buf)?;
            perf_bufs.push(buf);
        }
        _perf_map = Some(perf);
    }
    let prog: &mut KProbe = ebpf
        .program_mut(if mode == "ring" { "to_ring" } else { "to_perf" })
        .unwrap()
        .try_into()?;
    prog.load()?;
    prog.attach("__x64_sys_getppid", 0)?;

    let done = Arc::new(AtomicUsize::new(0));
    let t = Instant::now();
    for cpu in 0..2 {
        let done = done.clone();
        std::thread::spawn(move || {
            hammer(cpu, calls);
            done.fetch_add(1, Ordering::Release);
        });
    }

    let (mut received, mut lost) = (0u64, 0u64);
    let mut fds: Vec<libc::pollfd> = match &ring {
        Some(r) => vec![r.as_raw_fd()],
        None => perf_bufs.iter().map(|b| b.as_raw_fd()).collect(),
    }
    .into_iter()
    .map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 })
    .collect();
    loop {
        let finished = done.load(Ordering::Acquire) == 2;
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 100) };
        if let Some(r) = ring.as_mut() {
            while let Some(item) = r.next() {
                received += (item.len() == 64) as u64;
            }
        }
        for b in perf_bufs.iter_mut() {
            b.for_each(|ev| match ev {
                PerfEvent::Sample { .. } => received += 1,
                PerfEvent::Lost { count } => lost += count,
            });
        }
        if finished {
            break; // one last drain after the producers stopped
        }
    }
    let wall = t.elapsed();

    let stats: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.map("STATS").unwrap())?;
    let attempted: u64 = stats.get(&0, 0)?.iter().sum();
    let ring_full: u64 = stats.get(&1, 0)?.iter().sum();
    let dropped = lost + ring_full;
    println!(
        "{mode:<4} {kib:>5} KiB attempted {attempted:>8} \
         received {received:>8} dropped {dropped:>8} ({:>4.1}%) \
         wall {:>5} ms {:>5.2} M events/s read",
        100.0 * dropped as f64 / attempted as f64,
        wall.as_millis(),
        received as f64 / wall.as_secs_f64() / 1e6
    );
    Ok(())
}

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
