// Loads the Rust kernel half and prints one line per exec.
// Usage: execsnoop [SECONDS]
use aya::{maps::RingBuf, programs::TracePoint, Ebpf};
use execsnoop_common::Event;
use std::os::fd::{AsFd, AsRawFd};
use std::time::{Duration, Instant};

fn main() -> anyhow::Result<()> {
    let secs = std::env::args().nth(1).and_then(|s| s.parse().ok());
    let secs = secs.unwrap_or(10);
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/execsnoop"
    )))?;
    let prog: &mut TracePoint =
        ebpf.program_mut("handle_exec").unwrap().try_into()?;
    prog.load()?;
    prog.attach("sched", "sched_process_exec")?;

    let mut ring = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    println!("{:<7} {:<16} FILENAME", "PID", "COMM");
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        // Sleep in poll(2) until the kernel says the ring has data.
        let mut pfd = libc::pollfd {
            fd: ring.as_fd().as_raw_fd(), events: libc::POLLIN, revents: 0,
        };
        unsafe { libc::poll(&mut pfd, 1, 100) };
        while let Some(item) = ring.next() {
            let e: Event =
                unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            let (comm, file) = (cstr(&e.comm), cstr(&e.filename));
            println!("{:<7} {comm:<16} {file}", e.pid);
        }
    }
    Ok(())
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}
