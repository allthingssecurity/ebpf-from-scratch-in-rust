// The record both halves agree on: one SSL_read or SSL_write, with the start
// of its plaintext.
#![no_std]

pub const MAX_DATA: usize = 256;
pub const DIR_READ: u8 = 0;
pub const DIR_WRITE: u8 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub pid: u32,
    pub len: u32, // bytes the call moved; data holds at most MAX_DATA
    pub dir: u8,
    pub comm: [u8; 16],
    pub data: [u8; MAX_DATA],
}
