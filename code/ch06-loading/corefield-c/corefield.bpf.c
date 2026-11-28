// The same field read in C, compiled against the 6.8 kernel's types. The
// preserve_access_index attribute (set on every struct in a vmlinux.h made
// by bpftool) makes clang record the access as a CO-RE relocation, which
// the loader rewrites for the kernel it runs on.
#include "vmlinux-6.8.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} RESULTS SEC(".maps");

SEC("kprobe/__x64_sys_getppid")
int tgid_core(void *ctx)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	int tgid = BPF_CORE_READ(task, tgid);
	__u32 i = tgid == (int)(bpf_get_current_pid_tgid() >> 32) ? 0 : 1;
	__u64 *n = bpf_map_lookup_elem(&RESULTS, &i);

	if (n)
		*n += 1;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
