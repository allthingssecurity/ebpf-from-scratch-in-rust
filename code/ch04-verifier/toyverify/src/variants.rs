// Chapter 3's filter and the broken programs we test both verifiers on.
use sockfilter::{filter, insn::*};

pub fn all() -> Vec<(&'static str, Vec<Insn>)> {
    vec![
        ("port_filter", filter::port_filter(443)),
        ("broken_filter", filter::broken_filter()),
        ("past_stack_top", past_stack_top()),
        ("unwritten_read", unwritten_read()),
        ("len_unmasked", len_as_size(false)),
        ("len_masked", len_as_size(true)),
        ("no_exit", no_exit()),
        ("retry_loop", retry_loop()),
        ("bounded_loop", bounded_loop()),
        ("write_r10", write_r10()),
        ("r0_unset", r0_unset()),
        ("dead_code", dead_code()),
    ]
}

/// bpf_skb_load_bytes(skb, 0, R10 + buf, len), with the packet in R6.
fn copy(a: &mut Asm, buf: i32, len: i32) {
    a.mov64_reg(R1, R6);
    a.mov64_imm(R2, 0);
    a.mov64_reg(R3, R10);
    a.alu64_imm(ADD, R3, buf);
    a.mov64_imm(R4, len);
    a.call(SKB_LOAD_BYTES);
}

/// A 20-byte IP header copied to R10 - 8: 12 bytes past the stack's top.
fn past_stack_top() -> Vec<Insn> {
    let mut a = Asm::new();
    a.mov64_reg(R6, R1);
    copy(&mut a, -8, 20);
    a.mov64_imm(R0, 0);
    a.exit();
    a.finish()
}

/// The header is at R10 - 24; read a byte below it that nobody wrote.
fn unwritten_read() -> Vec<Insn> {
    let mut a = Asm::new();
    a.mov64_reg(R6, R1);
    copy(&mut a, -24, 20);
    a.ldx(B, R0, R10, -32);
    a.exit();
    a.finish()
}

/// Copy the whole IP header, options too, into a 64-byte buffer: its
/// length is the low 4 bits of byte 0, times 4. Without the mask the
/// length could be up to 1020.
fn len_as_size(masked: bool) -> Vec<Insn> {
    let mut a = Asm::new();
    a.mov64_reg(R6, R1);
    copy(&mut a, -64, 20);
    a.jmp_imm(JNE, R0, 0, "drop");
    a.ldx(B, R4, R10, -64); // version and header length
    if masked {
        a.alu64_imm(AND, R4, 0x0f);
    }
    a.alu64_imm(LSH, R4, 2);
    a.jmp_imm(JEQ, R4, 0, "drop"); // the helper refuses a length of 0
    a.mov64_reg(R1, R6);
    a.mov64_imm(R2, 0);
    a.mov64_reg(R3, R10);
    a.alu64_imm(ADD, R3, -64);
    a.call(SKB_LOAD_BYTES);
    a.label("drop");
    a.mov64_imm(R0, 0);
    a.exit();
    a.finish()
}

/// Chapter 3's filter without its last instruction.
fn no_exit() -> Vec<Insn> {
    let mut p = filter::port_filter(443);
    p.pop();
    p
}

/// "Try again until the packet is long enough": it never will be.
fn retry_loop() -> Vec<Insn> {
    let mut a = Asm::new();
    a.mov64_reg(R6, R1);
    a.label("top");
    copy(&mut a, -24, 20);
    a.jmp_imm(JNE, R0, 0, "top");
    a.ldx(B, R0, R10, -24 + 9);
    a.exit();
    a.finish()
}

/// The same, but at most three tries, counted in R7.
fn bounded_loop() -> Vec<Insn> {
    let mut a = Asm::new();
    a.mov64_reg(R6, R1);
    a.mov64_imm(7, 0);
    a.label("top");
    copy(&mut a, -24, 20);
    a.jmp_imm(JEQ, R0, 0, "ok");
    a.alu64_imm(ADD, 7, 1);
    a.jmp_imm(JLT, 7, 3, "top");
    a.mov64_imm(R0, 0);
    a.exit();
    a.label("ok");
    a.ldx(B, R0, R10, -24 + 9);
    a.exit();
    a.finish()
}

fn write_r10() -> Vec<Insn> {
    let mut a = Asm::new();
    a.alu64_imm(ADD, R10, -8);
    a.mov64_imm(R0, 0);
    a.exit();
    a.finish()
}

fn r0_unset() -> Vec<Insn> {
    let mut a = Asm::new();
    a.mov64_reg(R6, R1);
    a.exit();
    a.finish()
}

/// Two instructions after the exit that no path reaches.
fn dead_code() -> Vec<Insn> {
    let mut a = Asm::new();
    a.mov64_imm(R0, 0);
    a.exit();
    a.mov64_imm(R0, 1);
    a.exit();
    a.finish()
}
