// Hand-made Ethernet frames for BPF_PROG_TEST_RUN: good packets and the
// malformed ones a parser must survive.

fn frame(ihl: u8, proto: u8, l4: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 12]; // lo uses all-zero MAC addresses
    f.extend_from_slice(&[0x08, 0x00]); // IPv4
    let hlen = ihl as usize * 4;
    let mut ip = vec![0u8; hlen.max(20)];
    ip[0] = 0x40 | ihl;
    let tot = (hlen + l4.len()) as u16;
    ip[2..4].copy_from_slice(&tot.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&[127, 0, 0, 1]);
    ip[16..20].copy_from_slice(&[127, 0, 0, 1]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(l4);
    f
}

/// A TCP header with these flags and options, then the payload.
fn tcp(dport: u16, flags: u8, opts: &[u8], payload: &[u8]) -> Vec<u8> {
    assert!(opts.len() % 4 == 0);
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&40000u16.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[12] = ((20 + opts.len()) / 4) as u8 * 16;
    t[13] = flags;
    t.extend_from_slice(opts);
    t.extend_from_slice(payload);
    t
}

const SYN: u8 = 0x02;
const PSH_ACK: u8 = 0x18;
// What Linux puts in a SYN on lo: MSS 65495, SACK permitted, timestamps,
// a no-op, window scale 7.
const LINUX: [u8; 20] = [
    2, 4, 0xff, 0xd7, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
];

pub fn all() -> Vec<(&'static str, Vec<u8>)> {
    let get = b"GET /products HTTP/1.1\r\n";
    let post = b"POST /checkout HTTP/1.1\r\n";
    // Timestamps option with length 0: a parser that adds the length to
    // its offset never moves again.
    let zero_len = [8, 0, 0, 0];
    vec![
        ("SYN to :80, MSS option", frame(5, 6, &tcp(80, SYN, &LINUX, &[]))),
        ("GET to :80", frame(5, 6, &tcp(80, PSH_ACK, &[], get))),
        ("POST to :8080", frame(5, 6, &tcp(8080, PSH_ACK, &[], post))),
        ("SYN, option length 0", frame(5, 6, &tcp(80, SYN, &zero_len, &[]))),
        ("UDP to :53", frame(5, 17, &[0, 53, 0, 53, 0, 8, 0, 0])),
        ("IHL 15, no room for TCP", frame(15, 6, &[])),
        ("cut after IP header", frame(5, 6, &[0, 80])),
        ("14-byte frame", vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0]),
    ]
}
