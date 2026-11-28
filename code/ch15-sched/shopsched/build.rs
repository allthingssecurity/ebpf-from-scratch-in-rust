// Compiles the C scheduler with clang and generates a Rust skeleton for it.
// Aya 0.16 cannot load struct_ops programs (research/facts.md, section 7).
use libbpf_cargo::SkeletonBuilder;
use std::{env, path::PathBuf};

const SRC: &str = "../bpf/shopsched.bpf.c";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap())
        .join("shopsched.skel.rs");
    SkeletonBuilder::new()
        .source(SRC)
        // vmlinux.h and the kernel's sched_ext headers (scx/) live in bpf/
        .clang_args(["-I../bpf"])
        .build_and_generate(&out)
        .unwrap();
    println!("cargo:rerun-if-changed={SRC}");
}
