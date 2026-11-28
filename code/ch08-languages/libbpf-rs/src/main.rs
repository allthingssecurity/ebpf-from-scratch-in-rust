// A Rust loader on libbpf: loads the C kernel half through its generated
// skeleton and prints one line per exec. Usage: execsnoop-rs [SECONDS]
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::RingBufferBuilder;
use std::mem::MaybeUninit;
use std::time::{Duration, Instant};

mod execsnoop {
    include!(concat!(env!("OUT_DIR"), "/execsnoop.skel.rs"));
}

fn main() -> anyhow::Result<()> {
    let secs = std::env::args().nth(1).and_then(|s| s.parse().ok());
    let secs = secs.unwrap_or(10);
    let mut storage = MaybeUninit::uninit();
    let builder = execsnoop::ExecsnoopSkelBuilder::default();
    let open = builder.open(&mut storage)?;
    let mut skel = open.load()?;
    skel.attach()?;

    let mut builder = RingBufferBuilder::new();
    builder.add(&skel.maps.events, |data: &[u8]| {
        // struct event from execsnoop.h: u32 pid, char comm[16], filename[128]
        let pid = u32::from_le_bytes(data[0..4].try_into().unwrap());
        let (comm, file) = (cstr(&data[4..20]), cstr(&data[20..148]));
        println!("{pid:<7} {comm:<16} {file}");
        0
    })?;
    let ring = builder.build()?;
    println!("{:<7} {:<16} FILENAME", "PID", "COMM");
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        ring.poll(Duration::from_millis(100))?;
    }
    Ok(())
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}
