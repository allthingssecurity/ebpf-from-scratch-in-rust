// Loads hello.bpf.o, waits, then prints the counts the kernel side collected.
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include "hello.skel.h"

int main(int argc, char **argv)
{
	int secs = argc > 1 ? atoi(argv[1]) : 5;
	struct hello_bpf *skel = hello_bpf__open_and_load();

	if (!skel || hello_bpf__attach(skel)) {
		fprintf(stderr, "load or attach failed (run with sudo)\n");
		return 1;
	}
	printf("counting execve() for %d seconds...\n", secs);
	sleep(secs);

	int fd = bpf_map__fd(skel->maps.execs);
	char key[16] = {}, next[16];
	__u64 n;
	// Walk the map from user space: NULL key means "give me the first one".
	char *prev = NULL;
	while (bpf_map_get_next_key(fd, prev, next) == 0) {
		bpf_map_lookup_elem(fd, next, &n);
		printf("%-16s %llu\n", next, (unsigned long long)n);
		__builtin_memcpy(key, next, sizeof(key));
		prev = key;
	}
	hello_bpf__destroy(skel);
	return 0;
}
