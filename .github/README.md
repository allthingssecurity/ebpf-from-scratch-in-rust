# eBPF from Scratch in Rust: the code

This is the code for the book **[eBPF from Scratch in Rust](https://leanpub.com/ebpffromscratchinrust)**: how to run
your own Rust code inside the Linux kernel safely, for tracing, networking and security. The book builds the eBPF
machine before using it (raw instructions through the `bpf()` system call, a small interpreter, a toy verifier), then
moves to Aya, libbpf, CO-RE and real tools, and ends with the design of a complete eBPF system.

Every program here ran on real Google Cloud VMs, and `results/raw/` holds the outputs the book quotes.

## What's where

| Folder | Chapter | What it covers |
|---|---|---|
| `code/lab/` | 2 | create, set up, use and delete the lab VMs with `gcloud` |
| `code/shop/` | 2 on | the small shop backend the book traces, filters and breaks |
| `code/ch01-hello/` | 1 | a first eBPF program in Rust, and what strace costs in comparison |
| `code/ch02-lab/` | 2 | what the lab VM looks like inside |
| `code/ch03-machine/` | 3 | the eBPF machine: raw instructions and a socket filter |
| `code/ch04-verifier/` | 4 | the verifier, a toy verifier, veristat |
| `code/ch05-maps/` | 5 | maps: counters, ring buffers, LRU, atomics |
| `code/ch06-loading/` | 6 | from Rust to the kernel: ELF, BTF, CO-RE, the JIT |
| `code/ch07-hooks/` | 7 | kprobes, uprobes, tracepoints and what each costs |
| `code/ch08-languages/` | 8 | the same tool in other languages |
| `code/ch09-tracing/` | 9 | why is checkout slow? |
| `code/ch10-profiling/` | 10 | CPU at 90%, which function? |
| `code/ch11-xdp/` | 11 | XDP: packets before the kernel sees them |
| `code/ch12-tc/` | 12 | TC and cgroups |
| `code/ch13-chaos/` | 13 | breaking things on purpose |
| `code/ch14-lsm/` | 14 | LSM programs: watching code you didn't write |
| `code/ch15-sched/` | 15 | struct_ops and sched_ext |
| `code/ch16-limits/` | 16 | limits and attacks |
| `code/ch17-design/` | 17 | the design of a complete eBPF agent |
| `results/raw/` | all | the real outputs quoted in the book |

## Before you start

- **Your laptop (macOS or Linux):** a terminal, git, and Google's `gcloud` CLI (`brew install --cask gcloud-cli` on
  macOS, Google's apt repository on Ubuntu/Debian, or Cloud Shell, which has both). No Rust and no compiler: nothing
  is built on the laptop.
- **Google Cloud:** an account with billing, a project, and the Compute Engine API switched on
  (`gcloud services enable compute.googleapis.com`). Set a budget alert while you're in the billing pages.
- **The lab VM:** Rust (stable and a pinned nightly), clang, bpftool, bpftrace and bpf-linker, all installed on the VM
  by `code/lab/setup-vm.sh`.

The book's "Before you start" section covers each step, and chapter 2 builds the lab.

## Running the lab

You need a Google Cloud account and `gcloud` (Cloud Shell works). Put your project ID in `code/lab/env.sh`, or set
`PROJECT` in your shell. Chapter 2 walks through it; in short:

    cd code/lab
    ./free-vm.sh ebpf1 && ./wait.sh ebpf1 && ./setup-vm.sh ebpf1   # e2-micro, clang, libbpf, bpftool
    ./push.sh ebpf1 ch01-hello && ./on.sh ebpf1 'code/ch01-hello/run.sh'
    ./down.sh ebpf1                                                # delete it when you're done

The main VM fits Google's always-free tier. Some chapters resize it or add a second VM; delete them when you stop.

## Notes

- In `results/raw/`, the lab user's name and the Google Cloud project ID have been replaced (`user`, `my-project`).
  Everything else is as it came off the VMs.
- The keys and credentials in `code/ch14-lsm/` and `code/ch17-design/` are fakes planted as bait for the LSM
  programs (one is AWS's own documentation example).
- This is teaching code. It has not been audited; test it before you rely on it.
