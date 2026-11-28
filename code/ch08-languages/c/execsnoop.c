// Loads execsnoop.bpf.o through its generated skeleton and prints one line
// per exec. Usage: execsnoop-c [SECONDS]
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <bpf/libbpf.h>
#include "execsnoop.skel.h"
#include "../bpf/execsnoop.h"

static int on_event(void *ctx, void *data, size_t len)
{
	const struct event *e = data;

	printf("%-7u %-16s %s\n", e->pid, e->comm, e->filename);
	return 0;
}

int main(int argc, char **argv)
{
	int secs = argc > 1 ? atoi(argv[1]) : 10;
	struct execsnoop_bpf *skel = execsnoop_bpf__open_and_load();

	if (!skel || execsnoop_bpf__attach(skel)) {
		fprintf(stderr, "load or attach failed (run with sudo)\n");
		return 1;
	}
	struct ring_buffer *rb = ring_buffer__new(
		bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
	setvbuf(stdout, NULL, _IOLBF, 0); // a line as soon as it happens
	printf("%-7s %-16s %s\n", "PID", "COMM", "FILENAME");
	time_t end = time(NULL) + secs;
	while (time(NULL) < end)
		ring_buffer__poll(rb, 100 /* ms */);
	ring_buffer__free(rb);
	execsnoop_bpf__destroy(skel);
	return 0;
}
