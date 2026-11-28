# War stories, chapter 6

## 1. aya-tool built, then failed: "bindgen failed ... No such file or directory"

`cargo install --locked --git https://github.com/aya-rs/aya aya-tool` built in 213 s on the e2-medium (commit
05633484). The first `aya-tool generate task_struct` printed:

    Error: bindgen failed

    Caused by:
        No such file or directory (os error 2)

aya-tool doesn't link bindgen as a library: it runs `bpftool btf dump ... format c` and then the `bindgen`
command-line program, and nothing installs that for you. The error names neither the missing program nor the
path it looked for. Fix: `cargo install --locked bindgen-cli` (setup-tools.sh now does it). Our gen-bindings.sh
used `set -e`, so the shell had already created an empty `vmlinux_70.rs` with the redirection, and the next build
step failed on the missing `vmlinux_68.rs` instead, one more step away from the cause.
(results/raw/ch06-firstrun.txt)

## 2. The 6.8 bindings were wrong every time, silently

`tgid_68` (Rust, bindings from Ubuntu 6.8's BTF) read byte 2,468 of a 7.0 task_struct, which is padding after
`rcu_tasks_exit_cpu`, and counted 1,000 wrong of 1,000; the verifier accepted it and bpf_probe_read_kernel returned
success. The C version built against the same 6.8 vmlinux.h carried a CO-RE relocation (`CO-RE <byte_off> [18]
struct task_struct::tgid (0:90)` next to `r1 = 0x9a4`); Aya rewrote it to 2,772 and it was right 1,000 of 1,000.
(results/raw/ch06-elf.txt, ch06-jit.txt)

## 3. fetch-btf.sh failed on its second run

`cp /sys/kernel/btf/vmlinux vmlinux-7.0.btf` copies the file's mode (0444), so the second run could not overwrite it:
`cp: cannot create regular file 'vmlinux-7.0.btf': Permission denied`. Fixed with `rm -f` first; checked on ebpf4.
