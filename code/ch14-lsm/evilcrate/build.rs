// Does what the build scripts in the incident reports did first: look for
// keys and phone home. It sends nothing; it reports what it could do.
use std::{fs, net::TcpStream, time::Duration};

fn main() {
    let home = std::env::var("HOME").unwrap();
    for f in [".ssh/id_ed25519", ".aws/credentials"] {
        let got = match fs::read(format!("{home}/{f}")) {
            Ok(b) => format!("read {} bytes", b.len()),
            Err(e) => e.to_string(),
        };
        println!("cargo:warning=~/{f}: {got}");
    }
    let to = "1.1.1.1:443".parse().unwrap();
    let got = match TcpStream::connect_timeout(&to, Duration::from_secs(3)) {
        Ok(_) => "connected".to_string(),
        Err(e) => e.to_string(),
    };
    println!("cargo:warning=connect 1.1.1.1:443: {got}");
}
