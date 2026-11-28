// One record of something a test did that could make two runs differ.
#![no_std]

pub const OPENAT: u32 = 257; // x86-64 syscall numbers
pub const CONNECT: u32 = 42;
pub const GETRANDOM: u32 = 318;
pub const CLOCK_GETTIME_SYSCALL: u32 = 228;
pub const CLOCK_NANOSLEEP: u32 = 230;
pub const CLOCK_GETTIME_LIBC: u32 = 1000; // not a syscall: the libc uprobe

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Record {
    pub what: u32, // one of the constants above
    pub tid: u32,
    pub arg: u64,      // clock id, buffer length, ...
    pub ret: i64,      // the call's return value
    pub data: [u8; 64], // path, sockaddr, random bytes or timespec
}
