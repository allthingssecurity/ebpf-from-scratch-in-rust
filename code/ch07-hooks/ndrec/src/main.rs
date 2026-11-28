// Runs a command and records the inputs that can make two runs of it differ.
// Usage: ndrec OUTFILE -- COMMAND [ARGS...]
use anyhow::Context;
use aya::{
    maps::{HashMap, RingBuf},
    programs::{uprobe::UProbeScope, RawTracePoint, UProbe},
    Ebpf,
};
use ndrec_common::*;
use std::io::Write;
use std::{fs::File, process::Command, time::Duration};

const LIBC: &str = "/lib/x86_64-linux-gnu/libc.so.6";

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let sep = args.iter().position(|a| a == "--").context("missing --")?;
    let mut out = File::create(&args[1])?;
    let cmd = &args[sep + 1..];

    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/ndrec"
    )))?;
    for (prog, tp) in [("sys_enter", "sys_enter"), ("sys_exit", "sys_exit")] {
        let p: &mut RawTracePoint = ebpf.program_mut(prog).unwrap().try_into()?;
        p.load()?;
        p.attach(tp)?;
    }
    for prog in ["clock_enter", "clock_exit"] {
        let p: &mut UProbe = ebpf.program_mut(prog).unwrap().try_into()?;
        p.load()?;
        p.attach(["clock_gettime"], LIBC, UProbeScope::AllProcesses)?;
    }

    // Record by command name, which the kernel sets at exec. (Filtering by
    // pid is racy here: Command::spawn returns only after the exec.)
    let base = cmd[0].rsplit('/').next().unwrap().as_bytes();
    let mut comm = [0u8; 16];
    let n = base.len().min(15);
    comm[..n].copy_from_slice(&base[..n]);
    let mut target: HashMap<_, [u8; 16], u8> =
        HashMap::try_from(ebpf.map_mut("TARGET").unwrap())?;
    target.insert(&comm, &1, 0)?;
    let mut child = Command::new(&cmd[0]).args(&cmd[1..]).spawn()?;

    let mut ring = RingBuf::try_from(ebpf.take_map("RECORDS").unwrap())?;
    let mut fmt = Formatter::default();
    let mut n = 0;
    loop {
        let done = child.try_wait()?.is_some();
        while let Some(item) = ring.next() {
            let r: Record =
                unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            writeln!(out, "{}", fmt.line(&r))?;
            n += 1;
        }
        if done {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    eprintln!("ndrec: {n} records, {} clock reads, {} clock syscalls",
              fmt.clock_reads, fmt.clock_syscalls);
    Ok(())
}

#[derive(Default)]
struct Formatter {
    first: [Option<f64>; 8], // first reading of each clock, in ms
    clock_reads: u32,
    clock_syscalls: u32,
}

impl Formatter {
    fn line(&mut self, r: &Record) -> String {
        let d = &r.data;
        match r.what {
            OPENAT => {
                let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
                let path = String::from_utf8_lossy(&d[..end]);
                format!("openat(\"{path}\") = {}", r.ret)
            }
            CONNECT if u16::from_le_bytes([d[0], d[1]]) == 2 => {
                let port = u16::from_be_bytes([d[2], d[3]]);
                let ip = format!("{}.{}.{}.{}", d[4], d[5], d[6], d[7]);
                format!("connect({ip}:{port}) = {}", r.ret)
            }
            CONNECT => format!("connect(family {}) = {}", d[0], r.ret),
            GETRANDOM => {
                let n = (r.ret.max(0) as usize).min(8);
                let hex: String =
                    d[..n].iter().map(|b| format!("{b:02x}")).collect();
                format!("getrandom({} bytes) = {}: {hex}...", r.arg, r.ret)
            }
            CLOCK_NANOSLEEP => {
                format!("clock_nanosleep({:.1} ms) = {}", ms(d), r.ret)
            }
            CLOCK_GETTIME_SYSCALL => {
                self.clock_syscalls += 1;
                format!("clock_gettime syscall (clock {})", r.arg)
            }
            CLOCK_GETTIME_LIBC => {
                self.clock_reads += 1;
                let names = ["REALTIME", "MONOTONIC", "PROCESS", "THREAD",
                             "RAW", "REALTIME_COARSE", "MONOTONIC_COARSE",
                             "BOOTTIME"];
                let c = (r.arg as usize).min(7);
                let t0 = *self.first[c].get_or_insert(ms(d));
                let t = ms(d) - t0;
                format!("clock_gettime({}) = start + {t:.1} ms", names[c])
            }
            _ => format!("syscall {} = {}", r.what, r.ret),
        }
    }
}

// A struct timespec (seconds, nanoseconds) as milliseconds.
fn ms(d: &[u8; 64]) -> f64 {
    let s = i64::from_le_bytes(d[0..8].try_into().unwrap());
    let ns = i64::from_le_bytes(d[8..16].try_into().unwrap());
    s as f64 * 1e3 + ns as f64 / 1e6
}
