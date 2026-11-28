// The record the kernel half sends to the loader for every denied attempt.
#![no_std]

pub const HOOK_CONNECT: u8 = 1; // cgroup/connect4: a connect() refused
pub const HOOK_PACKET: u8 = 2; // cgroup_skb/egress: a packet dropped

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Denied {
    pub pid: u32,      // 0 for packets: no process context there
    pub daddr: u32,    // network byte order
    pub dport: u16,    // host byte order
    pub proto: u8,     // IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP, ...
    pub hook: u8,      // HOOK_CONNECT or HOOK_PACKET
    pub comm: [u8; 16],
}
