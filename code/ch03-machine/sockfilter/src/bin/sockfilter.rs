// Load "tcp port N" into the kernel by hand and count what it lets through.
// Usage: sockfilter [PORT] [SECONDS]   count matching packets on lo
//        sockfilter --dump [PORT]      print the instructions as bytes
//        sockfilter --broken           load a wrong program, print the log
use sockfilter::{filter, insn::Insn, sys};
use std::io;
use std::mem::{size_of, zeroed};
use std::time::{Duration, Instant};

const ETH_P_IP: u16 = 0x0800;
const SOL_PACKET: i32 = 263;
const PACKET_STATISTICS: i32 = 6;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let num = |i: usize, default| {
        args.get(i).and_then(|s| s.parse().ok()).unwrap_or(default)
    };
    match args.first().map(String::as_str) {
        Some("--dump") => dump(&filter::port_filter(num(1, 443) as u16)),
        Some("--broken") => {
            let res = sys::load(&filter::broken_filter(), "broken");
            println!("{}", res.err().unwrap_or("loaded?!".into()));
        }
        _ => {
            if let Err(e) = count(num(0, 443) as u16, num(1, 10)) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
}

fn dump(prog: &[Insn]) {
    println!("{:>3}  {:>4} {:>4} {:>4} {:>11}   bytes", "pc", "code",
             "dst", "src", "off imm");
    for (pc, i) in prog.iter().enumerate() {
        let hex: Vec<String> =
            i.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        println!("{pc:>3}  0x{:02x} {:>4} {:>4} {:>4} {:>6}   {}", i.code,
                 i.dst(), i.src(), i.off, i.imm, hex.join(" "));
    }
}

fn count(port: u16, secs: u64) -> io::Result<()> {
    let prog = filter::port_filter(port);
    // On failure the message holds the error and the verifier's log.
    let loaded = sys::load(&prog, "port_filter");
    let (fd, stats) = loaded.map_err(io::Error::other)?;
    println!("loaded {} instructions, fd {fd}; verifier: {stats}", prog.len());
    let socks = [lo_socket(Some(fd))?, lo_socket(None)?];
    println!("counting TCP port {port} on lo for {secs} s");

    let mut counts = [0u64; 2];
    let mut shown = 0;
    let end = Instant::now() + Duration::from_secs(secs);
    let mut buf = [0u8; 64];
    while Instant::now() < end {
        let mut fds = socks.map(|fd| libc::pollfd { fd, events: libc::POLLIN,
                                                    revents: 0 });
        unsafe { libc::poll(fds.as_mut_ptr(), 2, 100) };
        for (k, &s) in socks.iter().enumerate() {
            loop {
                // MSG_TRUNC: return the packet's real length, copy 64 bytes
                let len = unsafe {
                    libc::recv(s, buf.as_mut_ptr().cast(), buf.len(),
                               libc::MSG_TRUNC)
                };
                if len < 0 {
                    break; // EAGAIN: nothing more queued
                }
                counts[k] += 1;
                if k == 0 && shown < 4 {
                    shown += 1;
                    println!("  {}  {len} bytes", summary(&buf));
                }
            }
        }
    }
    println!("{:<16} {:>9} {:>8}", "socket", "packets", "dropped");
    for (k, name) in ["with filter", "without filter"].iter().enumerate() {
        println!("{name:<16} {:>9} {:>8}", counts[k], drops(socks[k]));
    }
    Ok(())
}

/// An AF_PACKET socket on lo that sees IPv4 packets from the IP header on.
fn lo_socket(prog_fd: Option<i32>) -> io::Result<i32> {
    let err = io::Error::last_os_error;
    // Protocol 0 receives nothing until bind(), so no packet can slip in
    // before the filter is attached.
    let s = unsafe {
        libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0)
    };
    if s < 0 {
        return Err(err());
    }
    if let Some(fd) = prog_fd {
        sys::attach(s, fd)?;
    }
    let big: i32 = 16 << 20; // room for bursts while we print
    unsafe {
        libc::setsockopt(s, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE,
                         (&raw const big).cast(), 4)
    };
    let mut sll: libc::sockaddr_ll = unsafe { zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ETH_P_IP.to_be();
    sll.sll_ifindex = unsafe { libc::if_nametoindex(c"lo".as_ptr()) } as i32;
    let size = size_of::<libc::sockaddr_ll>() as u32;
    if unsafe { libc::bind(s, (&raw const sll).cast(), size) } < 0 {
        return Err(err());
    }
    Ok(s)
}

/// Packets the kernel had to throw away because our queue was full.
fn drops(s: i32) -> u32 {
    let mut st = [0u32; 2]; // struct tpacket_stats { packets, drops }
    let mut len = 8u32;
    unsafe {
        libc::getsockopt(s, SOL_PACKET, PACKET_STATISTICS,
                         st.as_mut_ptr().cast(), &mut len)
    };
    st[1]
}

fn summary(p: &[u8]) -> String {
    let ihl = ((p[0] & 0x0f) * 4) as usize;
    let port = |i: usize| u16::from_be_bytes([p[ihl + i], p[ihl + i + 1]]);
    format!("{}.{}.{}.{}:{} -> {}.{}.{}.{}:{}", p[12], p[13], p[14], p[15],
            port(0), p[16], p[17], p[18], p[19], port(2))
}
