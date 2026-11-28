// LSM programs: decide on every file open and every connect() made by a
// process in a scoped cgroup, and report honeytoken opens from anywhere.
#![no_std]
#![no_main]

mod offsets;

use aya_ebpf::{
    helpers::{
        bpf_d_path, bpf_get_current_ancestor_cgroup_id,
        bpf_get_current_cgroup_id, bpf_get_current_task,
        bpf_probe_read_kernel, bpf_probe_read_kernel_buf,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, map},
    maps::{lpm_trie::Key, Array, HashMap, LpmTrie, PerCpuArray, RingBuf},
    programs::LsmContext,
};
use offsets::*;
use warden_common::*;

const EPERM: i32 = 1;
const FMODE_WRITE: u32 = 0x2;
const FMODE_EXEC: u32 = 0x20; // __FMODE_EXEC in f_flags: open for exec
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const MAX_LEVEL: i32 = 8; // cgroup tree depth we look up for a scope

#[map] // cgroup id -> profile number (1..15)
static SCOPES: HashMap<u64, u32> = HashMap::with_max_entries(64, 0);
#[map] // profile number -> P_* flags
static FLAGS: Array<u32> = Array::with_max_entries(16, 0);
#[map] // [profile byte, path...] -> R_* bits; profile 0 = everyone
static RULES: LpmTrie<[u8; 1 + PATH_LEN], u32> =
    LpmTrie::with_max_entries(1024, 0);
#[map] // profile << 48 | IPv4 address << 16 | port -> 1
static CONNECTS: HashMap<u64, u8> = HashMap::with_max_entries(256, 0);
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);
#[map] // room for one path key: too big for the 512-byte stack
static SCRATCH: PerCpuArray<Key<[u8; 1 + PATH_LEN]>> =
    PerCpuArray::with_max_entries(1, 0);

// The profile of the calling process: its own cgroup, or the nearest
// ancestor cgroup that has one. Everyone else gets None.
#[inline(always)]
fn scope() -> Option<u32> {
    let own = unsafe { bpf_get_current_cgroup_id() };
    if let Some(&p) = unsafe { SCOPES.get(&own) } {
        return Some(p);
    }
    for level in 1..MAX_LEVEL {
        let id = unsafe { bpf_get_current_ancestor_cgroup_id(level) };
        if id == 0 || id == own {
            break;
        }
        if let Some(&p) = unsafe { SCOPES.get(&id) } {
            return Some(p);
        }
    }
    None
}

#[inline(always)]
fn flags(profile: u32) -> u32 {
    FLAGS.get(profile).copied().unwrap_or(0)
}

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    let retval: i32 = ctx.arg(1);
    if retval != 0 {
        return retval; // an earlier program already said no
    }
    check_open(&ctx).unwrap_or(0)
}

#[inline(always)]
fn check_open(ctx: &LsmContext) -> Option<i32> {
    let file: *const u8 = ctx.arg(0);
    let key = unsafe { &mut *SCRATCH.get_ptr_mut(0)? };
    // The path as the kernel resolved it: symlinks followed, no "..".
    let n = unsafe {
        bpf_d_path(
            file.add(FILE_F_PATH) as *mut _,
            key.data.as_mut_ptr().add(1) as *mut _,
            PATH_LEN as u32,
        )
    };
    if n <= 0 {
        return None;
    }
    // Compare the path and its NUL: the trie then tells a file rule
    // (NUL stored) from a directory rule (ends in '/').
    key.prefix_len = (1 + n as u32) * 8;
    key.data[0] = 0;
    let honey = RULES.get(key).copied().unwrap_or(0) & R_HONEYTOKEN != 0;
    let profile = scope();
    if !honey && profile.is_none() {
        return None; // the fast path for everybody else on the machine
    }
    let profile = profile.unwrap_or(0);
    key.data[0] = profile as u8;
    let rule = match profile {
        0 => 0,
        _ => RULES.get(key).copied().unwrap_or(0),
    };
    let f_mode: u32 = unsafe { bpf_probe_read_kernel(file.add(FILE_F_MODE)
        as *const u32) }.ok()?;
    let f_flags: u32 = unsafe { bpf_probe_read_kernel(file.add(FILE_F_FLAGS)
        as *const u32) }.ok()?;
    let fl = flags(profile);

    let (kind, deny) = if f_flags & FMODE_EXEC != 0 {
        let listed = fl & P_EXECS_LISTED != 0;
        let unlisted = listed && rule & (R_ALLOW_EXEC | R_QUIET) == 0;
        (EV_EXEC, unlisted || rule & R_DENY_EXEC != 0)
    } else if f_mode & FMODE_WRITE != 0 {
        let listed = fl & P_WRITES_LISTED != 0;
        let outside = listed && rule & R_ALLOW_WRITE == 0;
        (EV_WRITE, outside || rule & R_DENY_OPEN != 0)
    } else {
        (EV_OPEN, rule & R_DENY_OPEN != 0)
    };
    let log_exec = kind == EV_EXEC && fl & P_LOG_EXEC != 0
        && rule & R_QUIET == 0;
    if honey {
        report(EV_HONEYTOKEN, deny, profile, Some(key), 0, 0);
    } else if deny || log_exec {
        report(kind, deny, profile, Some(key), 0, 0);
    }
    Some(verdict(deny, fl))
}

#[inline(always)]
fn verdict(deny: bool, flags: u32) -> i32 {
    if deny && flags & P_BLOCK != 0 { -EPERM } else { 0 }
}

#[lsm(hook = "socket_connect")]
pub fn socket_connect(ctx: LsmContext) -> i32 {
    let retval: i32 = ctx.arg(3);
    if retval != 0 {
        return retval;
    }
    check_connect(&ctx).unwrap_or(0)
}

#[inline(always)]
fn check_connect(ctx: &LsmContext) -> Option<i32> {
    let profile = scope()?;
    let fl = flags(profile);
    if fl & P_CONNECTS_LISTED == 0 {
        return None;
    }
    let sa: *const u8 = ctx.arg(1);
    let family: u16 = unsafe { bpf_probe_read_kernel(sa as *const u16) }.ok()?;
    let (addr, port, deny) = match family {
        AF_INET => {
            let p: u16 = unsafe { bpf_probe_read_kernel(sa.add(2) as *const u16) }
                .ok()?;
            let a: u32 = unsafe { bpf_probe_read_kernel(sa.add(4) as *const u32) }
                .ok()?;
            let port = u16::from_be(p) as u64;
            let k = (profile as u64) << 48 | (a as u64) << 16 | port;
            (a, port as u32, unsafe { CONNECTS.get(&k) }.is_none())
        }
        // The policy lists IPv4 addresses only, so IPv6 is refused.
        AF_INET6 => (0, 0, true),
        _ => return None, // Unix sockets, netlink: not network access
    };
    if deny {
        report(EV_CONNECT, true, profile, None, addr, port);
    }
    Some(verdict(deny, fl))
}

#[inline(always)]
fn report(kind: u32, denied: bool, profile: u32,
          key: Option<&Key<[u8; 1 + PATH_LEN]>>, addr: u32, port: u32) {
    let Some(mut entry) = EVENTS.reserve::<Event>(0) else { return };
    let ev = unsafe { &mut *entry.as_mut_ptr() };
    ev.kind = kind;
    ev.denied = denied as u32;
    ev.profile = profile;
    ev.addr = addr;
    ev.port = port;
    ev.cgroup = unsafe { bpf_get_current_cgroup_id() };
    ev.unit[0] = 0;
    // task->cgroups->dfl_cgrp->kn->name: the cgroup directory's name, read
    // now. A short-lived job's cgroup is gone by the time user space looks.
    unsafe {
        let task = bpf_get_current_task() as *const u8;
        let name = read_ptr(task, TASK_STRUCT_CGROUPS)
            .and_then(|cs| read_ptr(cs, CSS_SET_DFL_CGRP))
            .and_then(|cg| read_ptr(cg, CGROUP_KN))
            .and_then(|kn| read_ptr(kn, KERNFS_NODE_NAME));
        if let Some(name) = name {
            let _ = bpf_probe_read_kernel_str_bytes(name, &mut ev.unit);
        }
    }
    ev.path[0] = 0;
    if let Some(key) = key {
        let _ = unsafe { bpf_probe_read_kernel_buf(
            key.data.as_ptr().add(1), &mut ev.path[..PATH_LEN]) };
        ev.path[PATH_LEN] = 0;
    }
    // Walk task->real_parent in the kernel, now, while every process in
    // the chain still exists. Offsets come from this kernel's BTF.
    let mut task = unsafe { bpf_get_current_task() } as *const u8;
    for i in 0..DEPTH {
        ev.pids[i] = 0;
        ev.comms[i] = [0; 16];
        if task.is_null() {
            continue;
        }
        unsafe {
            ev.pids[i] = bpf_probe_read_kernel(task.add(TASK_STRUCT_TGID)
                as *const u32).unwrap_or(0);
            let _ = bpf_probe_read_kernel_buf(task.add(TASK_STRUCT_COMM),
                                              &mut ev.comms[i]);
            task = bpf_probe_read_kernel(task.add(TASK_STRUCT_REAL_PARENT)
                as *const *const u8).unwrap_or(core::ptr::null());
        }
        if ev.pids[i] <= 1 {
            task = core::ptr::null(); // reached init: stop climbing
        }
    }
    entry.submit(0);
}

#[inline(always)]
unsafe fn read_ptr(base: *const u8, off: usize) -> Option<*const u8> {
    let p: *const u8 =
        bpf_probe_read_kernel(base.add(off) as *const *const u8).ok()?;
    if p.is_null() { None } else { Some(p) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// bpf_d_path and the LSM program type need a GPL-compatible licence.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
