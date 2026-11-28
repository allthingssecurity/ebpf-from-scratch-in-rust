// Runs in the kernel on every execve() and counts calls per command name.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, char[16]);		// TASK_COMM_LEN
	__type(value, __u64);
} execs SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")
int count_exec(void *ctx)
{
	char comm[16] = {};
	__u64 one = 1, *n;

	// The name of the process calling execve(), before it is replaced.
	bpf_get_current_comm(comm, sizeof(comm));
	n = bpf_map_lookup_elem(&execs, comm);
	if (n)
		__sync_fetch_and_add(n, 1);
	else
		bpf_map_update_elem(&execs, comm, &one, BPF_NOEXIST);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
