// A test process for scribble: prints the same greeting once a second.
// Usage: scribble-target [SECONDS]
use std::{thread, time::Duration};

#[no_mangle]
#[inline(never)]
pub extern "C" fn show(msg: *mut u8, len: usize) {
    let s = unsafe { std::slice::from_raw_parts(msg, len) };
    println!("{}", String::from_utf8_lossy(s));
}

fn main() {
    let arg = std::env::args().nth(1);
    let secs: u32 = arg.and_then(|s| s.parse().ok()).unwrap_or(8);
    println!("scribble-target: pid {}", std::process::id());
    for _ in 0..secs {
        let mut msg = *b"hello, world"; // a fresh copy each time
        show(msg.as_mut_ptr(), msg.len());
        thread::sleep(Duration::from_secs(1));
    }
}
