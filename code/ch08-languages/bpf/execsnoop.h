/* The record the kernel half sends for every exec. Shared by the C, Rust
 * (libbpf-rs) and Go loaders, which all use execsnoop.bpf.c. */
#ifndef EXECSNOOP_H
#define EXECSNOOP_H

#define FILENAME_LEN 128

struct event {
	__u32 pid;
	char comm[16];
	char filename[FILENAME_LEN];
};

#endif
