// The bpf(2) system call by hand: load a program, run it on test input,
// attach it to a socket. Struct layouts follow union bpf_attr in
// include/uapi/linux/bpf.h; we pass only the leading fields we use, and the
// kernel treats the rest as zero.
use crate::insn::Insn;
use std::io;

const BPF_PROG_LOAD: i32 = 5;
const BPF_PROG_TEST_RUN: i32 = 10;
const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
const SO_ATTACH_BPF: i32 = 50;

#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,   // pointer to the instructions
    license: u64, // pointer to a C string
    log_level: u32,
    log_size: u32,
    log_buf: u64, // where the verifier writes what it thought
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
}

#[repr(C)]
#[derive(Default)]
struct TestRunAttr {
    prog_fd: u32,
    retval: u32, // out: what the program returned
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
}

fn bpf<T>(cmd: i32, attr: &mut T) -> io::Result<i32> {
    let size = std::mem::size_of::<T>();
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr as *mut T, size) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(r as i32)
}

/// Load a socket filter. Ok: the program's fd and the verifier's last line.
/// Err: the error and the verifier's whole log.
pub fn load(insns: &[Insn], name: &str) -> Result<(i32, String), String> {
    let mut log = vec![0u8; 64 * 1024];
    let mut attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SOCKET_FILTER,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: c"GPL".as_ptr() as u64,
        log_level: 1,
        log_size: log.len() as u32,
        log_buf: log.as_mut_ptr() as u64,
        ..Default::default()
    };
    let n = name.len().min(15);
    attr.prog_name[..n].copy_from_slice(&name.as_bytes()[..n]);
    let res = bpf(BPF_PROG_LOAD, &mut attr);
    let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
    let log = String::from_utf8_lossy(&log[..end]).into_owned();
    match res {
        Ok(fd) => Ok((fd, log.lines().last().unwrap_or("").to_string())),
        Err(e) => Err(format!("BPF_PROG_LOAD: {e}\n{log}")),
    }
}

/// Ask the kernel to run a loaded program `repeat` times on `frame` (an
/// Ethernet frame; the kernel strips the 14-byte header as a packet socket
/// would). Returns what the program returned and the mean ns per run.
pub fn test_run(fd: i32, frame: &[u8], repeat: u32) -> io::Result<(u32, u32)> {
    let mut attr = TestRunAttr {
        prog_fd: fd as u32,
        data_size_in: frame.len() as u32,
        data_in: frame.as_ptr() as u64,
        repeat,
        ..Default::default()
    };
    bpf(BPF_PROG_TEST_RUN, &mut attr)?;
    Ok((attr.retval, attr.duration))
}

/// Attach a loaded socket filter to a socket.
pub fn attach(sock: i32, prog_fd: i32) -> io::Result<()> {
    let r = unsafe {
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            SO_ATTACH_BPF,
            &prog_fd as *const i32 as *const libc::c_void,
            4,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
