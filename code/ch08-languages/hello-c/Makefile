BPFTOOL ?= /usr/local/sbin/bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/; s/aarch64/arm64/')

hello: hello.c hello.skel.h
	cc -O2 -Wall -o $@ hello.c -lbpf -lelf -lz

hello.skel.h: hello.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

hello.bpf.o: hello.bpf.c vmlinux.h
	clang -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -c $< -o $@

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

clean:
	rm -f hello hello.bpf.o hello.skel.h vmlinux.h
