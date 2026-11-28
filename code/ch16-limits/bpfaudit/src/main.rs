// Logs every eBPF program load on this machine: who loaded it, on which
// CPU, the program's type, name and size, and whether it calls
// bpf_probe_write_user. Usage: bpfaudit [SECONDS]
use aya::{maps::RingBuf, programs::Lsm, Btf, Ebpf};
use bpfaudit_common::Event;
use std::time::{Duration, Instant};

// enum bpf_prog_type in include/uapi/linux/bpf.h, in order.
const TYPES: [&str; 33] = [
    "unspec", "socket_filter", "kprobe", "sched_cls", "sched_act",
    "tracepoint", "xdp", "perf_event", "cgroup_skb", "cgroup_sock",
    "lwt_in", "lwt_out", "lwt_xmit", "sock_ops", "sk_skb",
    "cgroup_device", "sk_msg", "raw_tracepoint", "cgroup_sock_addr",
    "lwt_seg6local", "lirc_mode2", "sk_reuseport", "flow_dissector",
    "cgroup_sysctl", "raw_tp_writable", "cgroup_sockopt", "tracing",
    "struct_ops", "ext", "lsm", "sk_lookup", "syscall", "netfilter",
];

fn main() -> anyhow::Result<()> {
    let arg = std::env::args().nth(1);
    let secs = arg.and_then(|s| s.parse().ok()).unwrap_or(30);
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../target-ebpf/bpfel-unknown-none/release/bpfaudit"
    )))?;
    let prog: &mut Lsm =
        ebpf.program_mut("bpf_prog_load").unwrap().try_into()?;
    prog.load("bpf_prog_load", &Btf::from_sys_fs()?)?;
    prog.attach()?;
    let mut ring = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;

    println!("watching program loads for {secs} s");
    println!(
        "{:>6} {:>7} {:>5} {:>3} {:<15} {:<15} {:<15} {:>5} {}",
        "TIME", "PID", "UID", "CPU", "COMM", "TYPE", "NAME", "INSNS", "NOTE"
    );
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(secs) {
        while let Some(item) = ring.next() {
            let e: Event =
                unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            let kind = TYPES.get(e.prog_type as usize).unwrap_or(&"?");
            let writes = e.write_user != 0;
            let note = if writes { "WRITES USER MEMORY" } else { "" };
            println!(
                "{:>6.2} {:>7} {:>5} {:>3} {:<15} {:<15} {:<15} {:>5} {}",
                start.elapsed().as_secs_f64(),
                e.pid, e.uid, e.cpu, cstr(&e.comm), kind,
                cstr(&e.name), e.insn_cnt, note
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}
