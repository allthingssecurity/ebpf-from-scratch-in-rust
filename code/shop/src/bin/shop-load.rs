// Plays customers: browse, search, add to cart, check out. Prints requests per
// second and latency percentiles per endpoint.
// Usage: shop-load [ADDR] [SECONDS] [CUSTOMERS]   (default 127.0.0.1:80 30 4)
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const QUERIES: [&str; 4] = ["red mug", "travel kettle", "wool scarf", "desk lamp"];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let addr = args.get(1).cloned().unwrap_or("127.0.0.1:80".into());
    let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(30);
    let customers: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(4);
    let end = Instant::now() + Duration::from_secs(secs);

    let threads: Vec<_> = (0..customers)
        .map(|user| {
            let addr = addr.clone();
            std::thread::spawn(move || customer(&addr, user + 1, end))
        })
        .collect();
    // endpoint -> (latencies in microseconds, errors)
    let mut all: BTreeMap<&str, (Vec<u64>, u64)> = BTreeMap::new();
    for t in threads {
        for (ep, (mut lat, err)) in t.join().unwrap() {
            let e = all.entry(ep).or_default();
            e.0.append(&mut lat);
            e.1 += err;
        }
    }
    println!("{:<10} {:>7} {:>8} {:>9} {:>9} {:>9} {:>6}", "endpoint", "count", "req/s",
             "p50 ms", "p99 ms", "max ms", "errors");
    for (ep, (mut lat, err)) in all {
        lat.sort_unstable();
        let pct = |p: f64| lat.get(((lat.len() as f64 * p) as usize).min(lat.len().saturating_sub(1)))
            .map_or(0.0, |&us| us as f64 / 1000.0);
        println!("{:<10} {:>7} {:>8.1} {:>9.2} {:>9.2} {:>9.2} {:>6}", ep, lat.len(),
                 lat.len() as f64 / secs as f64, pct(0.50), pct(0.99), pct(1.0), err);
    }
}

fn customer(addr: &str, user: u64, end: Instant) -> BTreeMap<&'static str, (Vec<u64>, u64)> {
    let mut stats: BTreeMap<&'static str, (Vec<u64>, u64)> = BTreeMap::new();
    let mut i = user * 7919; // a cheap, repeatable "random" sequence per customer
    while Instant::now() < end {
        i = i.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let product = (i >> 33) % 5000 + 1;
        let q = QUERIES[(i >> 20) as usize % QUERIES.len()].replace(' ', "+");
        let steps: [(&'static str, &str, String); 4] = [
            ("products", "GET", "/products".into()),
            ("search", "GET", format!("/search?q={q}")),
            ("cart", "POST", format!("/cart?user={user}&product={product}")),
            ("checkout", "POST", format!("/checkout?user={user}")),
        ];
        for (name, method, path) in steps.iter() {
            // Check out on one visit in three, like real shoppers.
            if *name == "checkout" && (i >> 40) % 3 != 0 {
                continue;
            }
            let t = Instant::now();
            let ok = request(addr, method, path).unwrap_or(false);
            let e = stats.entry(name).or_default();
            e.0.push(t.elapsed().as_micros() as u64);
            if !ok {
                e.1 += 1;
            }
        }
    }
    stats
}

fn request(addr: &str, method: &str, path: &str) -> std::io::Result<bool> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(s, "{method} {path} HTTP/1.1\r\nHost: shop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    let mut reply = Vec::new();
    s.read_to_end(&mut reply)?;
    Ok(reply.starts_with(b"HTTP/1.1 200"))
}
