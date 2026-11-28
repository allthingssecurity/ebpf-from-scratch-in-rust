// Chapter 3: the eBPF machine by hand, with nothing but libc.
pub mod filter; // "tcp port N" as eBPF instructions
pub mod insn; // the 8-byte encoding and a small assembler
pub mod pcap; // a minimal pcap file reader
pub mod sys; // bpf(2): load, test-run, attach
pub mod vm; // our interpreter
