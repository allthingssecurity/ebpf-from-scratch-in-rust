// The same tiny program on every kind of hook: add one to a per-CPU counter.
// The loader picks one program, attaches it, and measures what it costs.
#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{
        btf_tracepoint, fentry, fexit, kprobe, kretprobe, map, perf_event,
        raw_tracepoint, tracepoint, uprobe, uretprobe,
    },
    maps::PerCpuArray,
    programs::{
        BtfTracePointContext, FEntryContext, FExitContext, PerfEventContext,
        ProbeContext, RawTracePointContext, RetProbeContext, TracePointContext,
    },
};

// One slot per CPU, so CPUs never fight over a cache line and the loader
// can see which CPU each event ran on.
#[map]
static HITS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[inline(always)]
fn count() -> u32 {
    if let Some(n) = HITS.get_ptr_mut(0) {
        unsafe { *n += 1 }
    }
    0
}

#[kprobe]
pub fn on_kprobe(_ctx: ProbeContext) -> u32 { count() }

#[kretprobe]
pub fn on_kretprobe(_ctx: RetProbeContext) -> u32 { count() }

#[fentry]
pub fn on_fentry(_ctx: FEntryContext) -> u32 { count() }

#[fexit]
pub fn on_fexit(_ctx: FExitContext) -> u32 { count() }

#[tracepoint]
pub fn on_tracepoint(_ctx: TracePointContext) -> u32 { count() }

#[raw_tracepoint]
pub fn on_raw_tp(_ctx: RawTracePointContext) -> u32 { count() }

#[btf_tracepoint]
pub fn on_tp_btf(_ctx: BtfTracePointContext) -> u32 { count() }

#[uprobe]
pub fn on_uprobe(_ctx: ProbeContext) -> u32 { count() }

#[uretprobe]
pub fn on_uretprobe(_ctx: RetProbeContext) -> u32 { count() }

#[perf_event]
pub fn on_perf_event(_ctx: PerfEventContext) -> u32 { count() }

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";
