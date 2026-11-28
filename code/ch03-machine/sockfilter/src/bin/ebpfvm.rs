// Run "tcp port N" two ways on every IPv4 packet of a pcap file: in the
// kernel (BPF_PROG_TEST_RUN) and in our interpreter, and compare.
// Usage: ebpfvm FILE.pcap [PORT]
//        ebpfvm --broken      run the program the verifier rejects
use sockfilter::{filter, pcap, sys, vm::Vm};
use std::collections::BTreeMap;
use std::time::Instant;

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).ok_or("usage: ebpfvm FILE.pcap [PORT]")?;
    if path == "--broken" {
        let packet = [0u8; 64];
        let res = Vm::new(&packet).run(&filter::broken_filter());
        println!("broken_filter in our interpreter: {res:?}");
        return Ok(());
    }
    let port: u16 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(443);
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let (linktype, packets) = pcap::read(&bytes)?;
    if linktype != 1 {
        return Err(format!("link type {linktype}, want 1 (Ethernet)"));
    }
    let prog = filter::port_filter(port);
    let (fd, _) = sys::load(&prog, "port_filter")?;

    let (mut ipv4, mut kept_kernel, mut kept_ours, mut differ) = (0, 0, 0, 0);
    let mut steps: BTreeMap<usize, u64> = BTreeMap::new();
    let mut sample = None;
    for p in &packets {
        // Ethernet type 0x0800 is IPv4; lo frames carry zero MAC addresses.
        if p.data.len() < 14 || p.data[12..14] != [0x08, 0x00] {
            continue;
        }
        ipv4 += 1;
        let (kernel, _) = sys::test_run(fd, &p.data, 1).map_err(|e| {
            format!("BPF_PROG_TEST_RUN: {e}")
        })?;
        let mut vm = Vm::new(&p.data[14..]);
        let ours = vm.run(&prog)? as u32; // a socket filter returns 32 bits
        *steps.entry(vm.steps).or_default() += 1;
        kept_kernel += (kernel != 0) as u64;
        kept_ours += (ours != 0) as u64;
        if kernel != ours {
            differ += 1;
            println!("differ: packet of {} bytes: kernel {kernel:#x}, ours \
                      {ours:#x}", p.orig_len);
        }
        if ours != 0 && sample.is_none() {
            sample = Some(p.data.clone());
        }
    }
    println!("{} packets in {path}, {ipv4} IPv4", packets.len());
    println!("tcp port {port}: kernel kept {kept_kernel}, we kept \
              {kept_ours}, disagreements: {differ}");
    for (n, count) in &steps {
        println!("  {count:>6} packets ran {n} instructions");
    }
    if let Some(frame) = sample {
        bench(fd, &prog, &frame)?;
    }
    Ok(())
}

/// Time one kept packet, 1,000,000 runs: the kernel's JIT-compiled program
/// (test-run reports mean ns per run) against our interpreter.
fn bench(fd: i32, prog: &[sockfilter::insn::Insn], frame: &[u8])
    -> Result<(), String> {
    const N: u32 = 1_000_000;
    for round in 1..=3 {
        let (_, kernel_ns) =
            sys::test_run(fd, frame, N).map_err(|e| e.to_string())?;
        let t = Instant::now();
        for _ in 0..N {
            let mut vm = Vm::new(std::hint::black_box(&frame[14..]));
            std::hint::black_box(vm.run(prog)?);
        }
        let ours = t.elapsed().as_nanos() as f64 / N as f64;
        println!("round {round}: kernel {kernel_ns} ns per run, \
                  our interpreter {ours:.0} ns per run");
    }
    Ok(())
}
