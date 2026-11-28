// Runs in the kernel's security check for every eBPF program load and
// reports who loaded what. It never refuses a load.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_get_smp_processor_id,
        bpf_probe_read_kernel, bpf_probe_read_user,
    },
    macros::{lsm, map},
    maps::RingBuf,
    programs::LsmContext,
};
use bpfaudit_common::Event;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

// Offsets in union bpf_attr for BPF_PROG_LOAD. The union is user-space
// ABI (include/uapi/linux/bpf.h), so they never move: no BTF needed.
const PROG_TYPE: usize = 0;
const INSN_CNT: usize = 4;
const INSNS: usize = 8; // pointer to the loader's instructions
const PROG_NAME: usize = 48;

// The verifier walks every iteration; 4096 failed with "The sequence of
// 8193 jumps is too complex". Longer programs: only the first part.
const MAX_SCAN: u32 = 2048;
const CALL: u8 = 0x85; // BPF_JMP | BPF_CALL
const PROBE_WRITE_USER: i32 = 36; // BPF_FUNC_probe_write_user

// Since Linux 6.13 the kernel no longer logs programs that use
// bpf_probe_write_user, so look for the call in the instructions.
fn calls_write_user(insns: u64, cnt: u32) -> bool {
    for i in 0..MAX_SCAN {
        if i >= cnt {
            break;
        }
        let at = (insns + i as u64 * 8) as *const [u8; 8];
        let Ok(b) = (unsafe { bpf_probe_read_user(at) }) else {
            return false;
        };
        // code, then src_reg in the high nibble (0: a helper), off, imm
        let imm = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        if b[0] == CALL && b[1] >> 4 == 0 && imm == PROBE_WRITE_USER {
            return true;
        }
    }
    false
}

#[lsm(hook = "bpf_prog_load")]
pub fn bpf_prog_load(ctx: LsmContext) -> i32 {
    // Arguments: prog, attr, token, kernel, then the verdict so far.
    let attr: *const u8 = ctx.arg(1);
    let verdict: i32 = ctx.arg(4);
    let read_u32 = |off: usize| unsafe {
        bpf_probe_read_kernel(attr.add(off) as *const u32).unwrap_or(0)
    };
    let insns = unsafe {
        bpf_probe_read_kernel(attr.add(INSNS) as *const u64).unwrap_or(0)
    };
    let insn_cnt = read_u32(INSN_CNT);
    let name = unsafe {
        bpf_probe_read_kernel(attr.add(PROG_NAME) as *const [u8; 16])
    };
    let e = Event {
        pid: (bpf_get_current_pid_tgid() >> 32) as u32,
        uid: bpf_get_current_uid_gid() as u32,
        cpu: unsafe { bpf_get_smp_processor_id() },
        prog_type: read_u32(PROG_TYPE),
        insn_cnt,
        write_user: calls_write_user(insns, insn_cnt) as u32,
        comm: bpf_get_current_comm().unwrap_or([0; 16]),
        name: name.unwrap_or([0; 16]),
    };
    let _ = EVENTS.output(&e, 0);
    verdict // pass on whatever the LSMs before us decided
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
