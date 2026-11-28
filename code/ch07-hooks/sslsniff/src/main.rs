// Prints the plaintext of TLS connections made with the system's OpenSSL.
// Usage: sslsniff [SECONDS]
use aya::{maps::RingBuf, programs::UProbe, programs::uprobe::UProbeScope, Ebpf};
use sslsniff_common::{Event, DIR_READ, MAX_DATA};
use std::time::{Duration, Instant};

const LIBSSL: &str = "/lib/x86_64-linux-gnu/libssl.so.3";

fn main() -> anyhow::Result<()> {
    let secs = std::env::args().nth(1).and_then(|s| s.parse().ok());
    let secs = secs.unwrap_or(10);
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/sslsniff"
    )))?;
    for (prog, sym) in [
        ("ssl_write", "SSL_write"),
        ("ssl_read_enter", "SSL_read"),
        ("ssl_read_exit", "SSL_read"),
    ] {
        let p: &mut UProbe = ebpf.program_mut(prog).unwrap().try_into()?;
        p.load()?;
        p.attach([sym], LIBSSL, UProbeScope::AllProcesses)?;
    }
    println!("tracing SSL_read/SSL_write in {LIBSSL}");

    let mut ring = RingBuf::try_from(ebpf.map_mut("EVENTS").unwrap())?;
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        while let Some(item) = ring.next() {
            // The kernel half wrote exactly one Event into each record.
            let ev: Event =
                unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            print_event(&ev);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn print_event(ev: &Event) {
    let comm = String::from_utf8_lossy(&ev.comm);
    let dir = if ev.dir == DIR_READ { "SSL_read " } else { "SSL_write" };
    let n = (ev.len as usize).min(MAX_DATA);
    // Show the first line or so, with control characters escaped.
    let text: String = ev.data[..n].iter().take(72)
        .flat_map(|&b| std::ascii::escape_default(b)).map(char::from).collect();
    println!("{:<8} {:>6} {dir} {:>5} bytes  {text}",
             comm.trim_end_matches('\0'), ev.pid, ev.len);
}
