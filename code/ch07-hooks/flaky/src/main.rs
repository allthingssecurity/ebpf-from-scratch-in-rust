// A test that fails about one run in ten. It reads a config file, checks the
// payment API is up, does a batch of work whose size comes from a random
// number, and asserts the batch finished within its time budget.
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::TcpStream;
use std::time::{Duration, Instant};

fn main() {
    let budget_ms: u64 = std::fs::read_to_string("/etc/flaky.conf")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(30);
    let payment_up = TcpStream::connect("127.0.0.1:9090").is_ok();

    // A random batch size, the way a property test or a shuffled fixture
    // would pick one. RandomState asks the kernel for 16 random bytes.
    let r = RandomState::new().build_hasher().finish();
    let batch = if r % 10 == 0 { 4 } else { 1 };

    let start = Instant::now();
    for _ in 0..batch {
        std::thread::sleep(Duration::from_millis(10)); // the "work"
    }
    let took = start.elapsed();

    let ok = payment_up && took < Duration::from_millis(budget_ms);
    println!("{} (batch {batch}, {} ms of {budget_ms} ms budget)",
             if ok { "PASS" } else { "FAIL" }, took.as_millis());
    std::process::exit(if ok { 0 } else { 1 });
}
