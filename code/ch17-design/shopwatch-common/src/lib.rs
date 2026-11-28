// What the kernel half writes and the loader reads: one definition, so the
// two sides can't disagree about a field's size or offset.
#![no_std]

/// Rows of the COST table. 0 is a request that reached no handler
/// (/health, a 404); 1 to 4 are the handlers, in the order the loader
/// attaches them; NONE collects disk and network bytes moved outside any
/// request of the backend (nginx, the journal thread, everyone else).
pub const ENDPOINTS: [&str; 5] =
    ["other", "products", "search", "add_to_cart", "checkout"];
pub const NONE: u32 = 5;
pub const ROWS: u32 = 6;

/// What one endpoint has cost so far. The map keeps one copy per CPU.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Cost {
    pub requests: u64,
    pub latency_ns: u64, // handle() entry to return, summed
    pub cpu_ns: u64,     // time on a CPU while serving, summed
    pub disk_bytes: u64, // block I/O submitted while serving
    pub net_tx: u64,     // bytes passed to tcp_sendmsg
    pub net_rx: u64,     // bytes read from TCP sockets
}

/// Totals per client address, as in chapter 5.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Client {
    pub requests: u64,
    pub blocked: u64,
    pub bytes_out: u64,
}

/// Every hook counts its runs per CPU, so the agent can show that each
/// one fires on every CPU (chapter 1's tracepoint did not).
pub const HOOKS: [&str; 11] = [
    "sched_process_exec", "do_fsync", "handle", "handler", "sched_switch",
    "block_bio_queue", "tcp_sendmsg", "tcp_cleanup_rbuf", "skb_ingress",
    "skb_egress", "file_open",
];

pub const PATH_LEN: usize = 128;

/// Sent through the ring buffer when someone opens a honeytoken.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Alert {
    pub pid: u32,
    pub uid: u32,
    pub cgroup: u64,
    pub comm: [u8; 16],
    pub path: [u8; PATH_LEN],
}

#[cfg(feature = "user")]
mod pod {
    unsafe impl aya::Pod for super::Cost {}
    unsafe impl aya::Pod for super::Client {}
}
