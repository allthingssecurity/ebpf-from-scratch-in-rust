// Runs in the kernel each time a program starts and counts starts per name.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_get_current_comm,
    macros::{map, tracepoint},
    maps::HashMap,
    programs::TracePointContext,
};

// Key: the 16-byte command name (TASK_COMM_LEN). Value: how many starts.
#[map]
static EXECS: HashMap<[u8; 16], u64> = HashMap::with_max_entries(1024, 0);

#[tracepoint]
pub fn count_exec(_ctx: TracePointContext) -> u32 {
    // The exec has already happened, so this is the new program's name.
    let Ok(comm) = bpf_get_current_comm() else { return 0 };
    match EXECS.get_ptr_mut(&comm) {
        // A plain add, not an atomic one: two CPUs bumping the same name at
        // the same moment can lose a count. (Rust's core has no AtomicU64
        // on the default eBPF CPU target.) Chapter 5 fixes it.
        Some(n) => unsafe { *n += 1 },
        None => {
            let _ = EXECS.insert(&comm, &1, 0);
        }
    }
    0
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

// Some helpers are only available to GPL-compatible programs.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
