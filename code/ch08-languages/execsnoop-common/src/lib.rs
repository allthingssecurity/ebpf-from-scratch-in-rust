// The record the kernel half sends for every exec (the same layout as
// bpf/execsnoop.h, which the C, libbpf-rs and Go versions use).
#![no_std]

pub const FILENAME_LEN: usize = 128;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub pid: u32,
    pub comm: [u8; 16],
    pub filename: [u8; FILENAME_LEN],
}
