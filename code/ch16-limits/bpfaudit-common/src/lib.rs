// One record per program load, shared by the kernel and user halves.
#![no_std]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub pid: u32,
    pub uid: u32,
    pub cpu: u32,
    pub prog_type: u32,
    pub insn_cnt: u32,
    pub write_user: u32, // calls bpf_probe_write_user (first 2048 insns)
    pub comm: [u8; 16],
    pub name: [u8; 16],
}
