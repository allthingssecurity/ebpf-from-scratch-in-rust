// Calls one cheap system call in a tight loop and prints the time per call.
// Usage: syscall-bench getppid|write [CALLS]
use std::fs::File;
use std::io::Write;
use std::time::Instant;

// A real function with a stable symbol, so a uprobe has somewhere to attach.
#[no_mangle]
#[inline(never)]
pub extern "C" fn bench_getppid() -> u32 {
    std::os::unix::process::parent_id()
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn bench_write(f: &mut File) {
    f.write_all(b"x").unwrap();
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let what = args.get(1).map_or("getppid", |s| s.as_str());
    let calls = args.get(2).and_then(|s| s.parse().ok());
    let calls: u64 = calls.unwrap_or(2_000_000);
    let mut null = File::create("/dev/null").unwrap();
    let mut sink = 0u64;
    let t = Instant::now();
    for _ in 0..calls {
        match what {
            "write" => bench_write(&mut null),
            _ => sink += bench_getppid() as u64,
        }
    }
    let ns = t.elapsed().as_nanos() as f64 / calls as f64;
    println!("{what}: {calls} calls, {ns:.1} ns/call (sink {})", sink % 10);
}
