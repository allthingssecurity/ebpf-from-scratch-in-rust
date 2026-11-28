// Compiles the shared C kernel half with clang and generates a Rust skeleton
// for it, the way `bpftool gen skeleton` does for C.
use libbpf_cargo::SkeletonBuilder;
use std::{env, path::PathBuf};

const SRC: &str = "../bpf/execsnoop.bpf.c";

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap())
        .join("execsnoop.skel.rs");
    SkeletonBuilder::new()
        .source(SRC)
        .clang_args(["-I../bpf"])
        .build_and_generate(&out)
        .unwrap();
    println!("cargo:rerun-if-changed={SRC}");
}
