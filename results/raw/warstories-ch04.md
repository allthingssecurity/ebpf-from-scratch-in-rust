# War stories, chapter 4

All runs on ebpf3 (e2-medium, 2 vCPUs, kernel 7.0.0-1018-gcp, same image and toolchain as ebpf1), except the first
experiments, which ran on ebpf1 with the same results for the same code. Logs: results/raw/ch04-log-*.txt.

## 1. `.unwrap()` on a map lookup: "last insn is not an exit or jmp" (EINVAL)

`nullunwrap` does `PORTS.get_ptr_mut(&port).unwrap()`. The load fails with EINVAL and the log
`last insn is not an exit or jmp`, 0 instructions processed (results/raw/ch04-log-nullunwrap.txt). The disassembly
(results/raw/ch04-disasm.txt) shows the program ending `exit` followed by `call -0x1`: LLVM placed the noreturn call to
`core::option::unwrap_failed` after the exit, as the NULL branch's target. `check_subprogs()` in kernel/bpf/verifier.c
requires each subprogram's last instruction to be an exit or a jump. Further down, `panic_fmt` is `goto -0x1` (our
`loop {}` panic handler). Nothing in the message mentions maps, NULL or panics.

## 2. Slices and length subtraction give the verifier nothing

`slice` (`core::slice::from_raw_parts(data, data_end - data)` then `.get(12..14)`) and `lencheck`
(`if data_end - data < 14`) compile to the same instructions: `r1 -= r2` turns pkt_end - pkt into `scalar()`, the
check `if r3 > r1` teaches `R1=scalar(umin=14)`, and the read through R2 has `r=0`: "R2 offset is outside of the
packet". Rust's bounds-checked slice indexing can't be used for direct packet access.

## 3. LLVM rewrote `p + 1 > data_end` into `p >= data_end`, which the verifier can't use

The first `at()` helper used integer addresses (`ctx.data() + off`, compare `p + size > ctx.data_end()`). It worked at
fixed offsets and for 2-byte reads behind the variable IP header, but the first `hdrparse` (and the bounded option
scan) were rejected: "invalid access to packet, off=0 size=1, R4(id=4,off=0,r=0)". The instruction before:
`if r4 >= r2 goto` where R4 = data + off with the whole offset variable (fixed off 0). LLVM dropped the `+ 1` because
data is a zero-extended u32 and off is small, so no overflow. `find_good_pkt_pointers()` returns early for
`dst_reg->off == 0 && range_right_open` ("This doesn't give us any range"). Reproduced in isolation as `optint`
(results/raw/ch04-log-optint.txt).

Fix that worked: pointer arithmetic, `(data as *const u8).wrapping_add(off)`, compare `p.wrapping_add(size) > end`.
LLVM kept `r += 2; if r > r2` and hdrparse loaded (4,827 insns). A minimal one-read repro (first option byte at
l4 + 20) was accepted with both versions: LLVM kept the constant in the pointer there. Also tried: hiding the size
with `core::hint::black_box` (rejected, because black_box went through the stack and the code then did pointer
arithmetic with `<<=` on a packet pointer: "R1 pointer arithmetic with <<= operator prohibited"), and an unbounded
payload scan for '\n' with the pointer helper, which LLVM compiled to a check on one register and a read through a
recomputed pointer with a new id (r=0): rejected. Neither is in the final code. The C world's tool for this class of
problem is libbpf's `barrier_var()` (empty inline asm); inline asm for BPF is unstable in Rust
(`asm_experimental_arch`).

## 4. The unbounded TCP option loop: E2BIG, "The sequence of 8193 jumps is too complex."

`optloop` (while off < end, off += len, no counter, no len < 2 check): rejected with E2BIG ("Argument list too long")
after 34,447 instructions processed, 0.26 s; the log is 45,886 lines. Adding a 10-iteration counter and `len < 2`
ends it: `optbounded` accepted at 5,167 insns. The bug the verifier stopped is real: an option with length 0 would
make the unbounded loop spin forever (the test-run frame "SYN, option length 0" exercises the bounded version).

## 5. Things the 7.0 verifier accepts that older ones (and our toy) don't

- `arraynull`: unwrap_unchecked on an Array lookup with a constant index is accepted (11 insns): d2102f2f5d75, v6.14.
- `unwritten_read` (toy variant): reading a stack byte never written is accepted for root: 6715df8d5d24, v6.3.
- `bounded_loop` (toy variant): back-edges are allowed for bpf_capable loaders since v5.3.
- An early variant `doffword` computed the TCP data offset from the 16-bit flags word (`u16::from_be(w) >> 12`)
  without a mask; I expected an unbounded offset, but the verifier tracks `be16` as [0, 0xffff] and accepted it
  (78 insns, in a first ebpf1 run whose output was not kept). Removed from the final code.

## 6. veristat can't open Aya objects

veristat v0.5.1 (prebuilt, sha256 checked) on the parsers object: libbpf fails with -95 (EOPNOTSUPP), first
"program '..unwrap_failed' is static and not supported", then, built without nullunwrap, "legacy map definitions in
'maps' section are not supported by libbpf v1.0+" (results/raw/ch04-veristat.txt). The published .sha256sum file
names the tarball veristat-main-amd64.tar.gz, not the asset's own name, so `sha256sum -c` failed until the script
checked the hash against the downloaded file name; the tarball's binary also lacked the execute bit.

## 7. hdrparse counted half the GET requests

Under shop-load, POSTs added up (1,712 = 2 x (559 + 198) + 198) but GETs were 1,118 instead of 2,236. A capture
(results/raw/ch04-segments.txt) shows shop-load sends "GET" (3 bytes), " ", the path and the rest as separate
segments; the 4-byte method read fails its bounds check on the 3-byte segment. nginx forwards each request to the
backend in one segment, which gives the 1,118 (559 + 559). The verifier proved the parser safe, not right.

## 8. Error numbers

EACCES ("Permission denied") for unsafe accesses, EINVAL for shape problems and some stack writes
(`invalid write to stack`, `infinite loop detected`, `unreachable insn`, `last insn is not an exit or jmp`), E2BIG
("Argument list too long") for the jump-sequence limit. None of the three strerror texts says "verifier".
