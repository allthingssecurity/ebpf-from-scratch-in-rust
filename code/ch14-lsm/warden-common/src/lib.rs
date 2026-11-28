// What the kernel half and the loader share: the policy bits, the key of
// the path rules, and the record sent for every event worth reporting.
#![no_std]

// Per profile (one profile per scoped cgroup), in the FLAGS map.
pub const P_BLOCK: u32 = 1; // deny for real; without it, only report
pub const P_LOG_EXEC: u32 = 2; // report every program started
pub const P_WRITES_LISTED: u32 = 4; // writes only where allow-write says
pub const P_CONNECTS_LISTED: u32 = 8; // connects only to allow-connect
pub const P_EXECS_LISTED: u32 = 16; // exec only what allow-exec lists

// Per path rule, the value in the RULES trie.
pub const R_DENY_OPEN: u32 = 1;
pub const R_DENY_EXEC: u32 = 2;
pub const R_ALLOW_WRITE: u32 = 4;
pub const R_HONEYTOKEN: u32 = 8;
pub const R_QUIET: u32 = 16; // an exec not worth a line (the ELF loader)
pub const R_ALLOW_EXEC: u32 = 32;

// Event kinds.
pub const EV_OPEN: u32 = 1;
pub const EV_WRITE: u32 = 2;
pub const EV_EXEC: u32 = 3;
pub const EV_CONNECT: u32 = 4;
pub const EV_HONEYTOKEN: u32 = 5;

pub const PATH_LEN: usize = 255;
pub const DEPTH: usize = 6; // process ancestry reported: self + 5 parents

// Key of the longest-prefix-match trie: profile byte, then the path. A
// rule's prefix length decides whether it matches a directory (no NUL at
// the end) or exactly one file (NUL included).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PathKey {
    pub prefix_bits: u32,
    pub data: [u8; 1 + PATH_LEN],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub kind: u32,
    pub denied: u32, // 1: refused (or would be, in report mode)
    pub profile: u32,
    pub addr: u32, // connect: IPv4 address, network byte order
    pub port: u32, // connect: port, host byte order
    pub cgroup: u64, // the caller's cgroup id
    pub unit: [u8; 64], // its cgroup's name: the systemd unit or session
    pub pids: [u32; DEPTH], // process ids: self, parent, grandparent...
    pub comms: [[u8; 16]; DEPTH],
    pub path: [u8; PATH_LEN + 1],
}
