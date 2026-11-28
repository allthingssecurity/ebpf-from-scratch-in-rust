# War stories, chapter 8

## 1. libbpf-cargo needs rustfmt

The first build of the libbpf-rs version failed in its build script:

```
error: failed to run custom build command for `execsnoop-rs v0.1.0 (.../ch08-languages/libbpf-rs)`
  error: 'rustfmt' is not installed for the toolchain 'stable-x86_64-unknown-linux-gnu'.
  help: run `rustup component add rustfmt` to install it
  thread 'main' (71612) panicked at build.rs:15:10:
  called `Result::unwrap()` on an `Err` value: failed to generate `/tmp/.tmprXohcA/execsnoop.o`
  Caused by:
      0: Failed to generate skeleton for /tmp/.tmprXohcA/execsnoop.o
      1: Failed to rustfmt: exit status: 1
```

libbpf-cargo formats the skeleton it generates by running rustfmt, so rustfmt is a build dependency of every
libbpf-rs project. Our lab's rustup install (minimal profile) had no rustfmt. Fix: `rustup component add rustfmt`.
The same build printed five clang warnings from vmlinux.h (`declaration does not declare anything
[-Wmissing-declarations]`, e.g. `struct aes_enckey;`) that the C Makefile's clang call did not show; bpf2go's clang call printed the same five. Both pass
their own warning flags to clang.

## 2. The Go version "built" but wasn't there

`go.mod` on the Mac was the hand-written one; the VM's had been rewritten by `go get -tool` and `go mod tidy`
(adding `tool github.com/cilium/ebpf/cmd/bpf2go` and `golang.org/x/sys`). The next push copied the old file over it,
and `go generate` failed with `go: updates to go.mod needed; to update it: go mod tidy`. run.sh then waited forever
for the missing Go tool's header line while holding the VM lock, until I killed it. Fixes: go.mod and go.sum now live
in the book's code folder as tidy wrote them, and run.sh/startup.sh give up after a timeout or when the tool exits.

## 3. The exec path is what the caller passed

run.sh first grepped for `/usr/bin/true` and found nothing in any of the five outputs. `sched_process_exec` records
`bprm->filename`, the path given to execve(), here `/bin/true` from `taskset -c 0 /bin/true`; it is not resolved
through the `/bin -> usr/bin` symlink.

## 4. The C version used five times the memory of the Rust one on the same libbpf code

Peak RSS: C/libbpf 17,220 KB, Rust/libbpf-rs 3,496 KB, for the same C kernel half. The C version links Ubuntu's
libbpf 1.3; libbpf-rs compiles in libbpf 1.7.0 (`libbpf-sys 1.7.1+v1.7.0` in Cargo.lock). strace (btf-read.sh):
libbpf 1.3 `read()`s /sys/kernel/btf/vmlinux (7,293,377 bytes) in 1,790 calls into its own memory, for the CO-RE
relocation of `ctx->__data_loc_filename`; libbpf 1.7 `mmap()`s the file in one call and reads none of it.

## 5. Aya's program is six times larger

xlated 1,288 bytes (160 instructions) and 696 bytes of x86 code for Aya, against 224 bytes (27 instructions) and 132
bytes for the C kernel half that the other four share (results/raw/ch08-verifier.txt). The dump shows why: Aya's
`bpf_get_current_comm()` fills a zeroed stack array and returns it in a `Result`, which is then copied byte by byte
into the ring buffer record; three calls to a `memset` subprogram (a byte loop from Rust's compiler builtins) zero
stack buffers; `read_at` goes through `bpf_probe_read_kernel` where C loads the field directly.
