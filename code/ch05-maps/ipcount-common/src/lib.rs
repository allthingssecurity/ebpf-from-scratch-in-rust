// Types the kernel half writes and the loader reads: one definition, so the
// two sides can't disagree about a field's size or offset.
#![no_std]

/// Totals for one client address. The map keeps one copy per CPU.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct Client {
    /// New connections to port 80 or 443 (one request each for our clients).
    pub requests: u64,
    /// Packets dropped because the address matched the blocklist.
    pub blocked: u64,
    /// Bytes nginx sent back to this address, IP headers included.
    pub bytes_out: u64,
}

/// One event per dropped packet, sent through the ring buffer.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Blocked {
    /// The source address in network byte order, as it was in the packet.
    pub addr: u32,
    pub port: u16,
    pub cpu: u16,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for Client {}
