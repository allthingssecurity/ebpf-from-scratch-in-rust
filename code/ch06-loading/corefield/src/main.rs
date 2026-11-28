// Loads the Rust or the C version of the tgid reader, calls getppid() a
// thousand times, and prints how many reads matched the real tgid.
// Usage: corefield rust|c [HOLD_SECONDS]
use aya::{maps::PerCpuArray, programs::KProbe, Ebpf};

const RUST_OBJ: &[u8] = aya::include_bytes_aligned!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../target-ebpf/bpfel-unknown-none/release/corefield"
));
const C_OBJ: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/../corefield-c/corefield.bpf.o");

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let which = args.get(1).map(String::as_str).unwrap_or("rust");
    let hold: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);

    let (mut ebpf, progs) = match which {
        "c" => (Ebpf::load_file(C_OBJ)?, vec!["tgid_core"]),
        _ => (Ebpf::load(RUST_OBJ)?, vec!["tgid_70", "tgid_68"]),
    };
    for name in &progs {
        let prog: &mut KProbe = ebpf.program_mut(name).unwrap().try_into()?;
        prog.load()?;
        prog.attach("__x64_sys_getppid", 0)?;
    }
    for _ in 0..1000 {
        unsafe { libc::syscall(libc::SYS_getppid) };
    }
    let results: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.map("RESULTS").unwrap())?;
    let get = |i: u32| -> u64 {
        results.get(&i, 0).map(|v| v.iter().sum()).unwrap_or(0)
    };
    for (n, name) in progs.iter().enumerate() {
        let i = 2 * n as u32;
        println!("{name:<10} right {:>5}  wrong {:>5}", get(i), get(i + 1));
    }
    std::thread::sleep(std::time::Duration::from_secs(hold));
    Ok(())
}
