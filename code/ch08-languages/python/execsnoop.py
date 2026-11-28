#!/usr/bin/env python3
# execsnoop with BCC. The C in PROG is compiled by LLVM, on this machine,
# every time the script starts. Usage: sudo python3 execsnoop.py [SECONDS]
import sys
import time
from bcc import BPF

PROG = r"""
#define FILENAME_LEN 128
struct event {
    u32 pid;
    char comm[16];
    char filename[FILENAME_LEN];
};
BPF_RINGBUF_OUTPUT(events, 64);  // 64 pages: 256 KiB

TRACEPOINT_PROBE(sched, sched_process_exec) {
    struct event *e = events.ringbuf_reserve(sizeof(*e));
    if (!e)
        return 0;
    e->pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    TP_DATA_LOC_READ_STR(&e->filename, filename, sizeof(e->filename));
    events.ringbuf_submit(e, 0);
    return 0;
}
"""

secs = int(sys.argv[1]) if len(sys.argv) > 1 else 10
b = BPF(text=PROG)


def on_event(ctx, data, size):
    e = b["events"].event(data)
    print(f"{e.pid:<7} {e.comm.decode():<16} {e.filename.decode()}",
          flush=True)


b["events"].open_ring_buffer(on_event)
print(f"{'PID':<7} {'COMM':<16} FILENAME", flush=True)
end = time.time() + secs
while time.time() < end:
    b.ring_buffer_poll(100)
