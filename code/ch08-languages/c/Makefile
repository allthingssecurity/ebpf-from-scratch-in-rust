BPFTOOL ?= /usr/local/sbin/bpftool
BPF := ../bpf

execsnoop-c: execsnoop.c execsnoop.skel.h
	cc -O2 -Wall -o $@ execsnoop.c -lbpf

execsnoop.skel.h: execsnoop.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

execsnoop.bpf.o: $(BPF)/execsnoop.bpf.c $(BPF)/execsnoop.h $(BPF)/vmlinux.h
	clang -O2 -g -target bpf -I$(BPF) -c $< -o $@

$(BPF)/vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

clean:
	rm -f execsnoop-c execsnoop.bpf.o execsnoop.skel.h
