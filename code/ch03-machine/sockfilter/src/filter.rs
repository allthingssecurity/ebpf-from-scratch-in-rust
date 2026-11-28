// "tcp port N" as eBPF instructions. The packet starts at the IPv4 header:
// we attach to a SOCK_DGRAM packet socket, which strips the link header.
use crate::insn::*;

pub fn port_filter(port: u16) -> Vec<Insn> {
    let mut a = Asm::new();
    a.mov64_reg(R6, R1); // R1 = the packet; calls clobber R1-R5, R6 survives
    // bpf_skb_load_bytes(skb, 0, R10 - 24, 20): IPv4 header to the stack
    a.mov64_reg(R1, R6);
    a.mov64_imm(R2, 0);
    a.mov64_reg(R3, R10);
    a.alu64_imm(ADD, R3, -24);
    a.mov64_imm(R4, 20);
    a.call(SKB_LOAD_BYTES);
    a.jmp_imm(JNE, R0, 0, "drop"); // shorter than 20 bytes
    a.ldx(B, R0, R10, -24 + 9); // protocol
    a.jmp_imm(JNE, R0, 6, "drop"); // not TCP
    a.ldx(H, R0, R10, -24 + 6); // flags and fragment offset
    a.be16(R0);
    a.jmp_imm(JSET, R0, 0x1fff, "drop"); // a later fragment has no ports
    a.ldx(B, R2, R10, -24); // version (4 bits), header length (4 bits)
    a.alu64_imm(AND, R2, 0x0f);
    a.alu64_imm(LSH, R2, 2); // header length in bytes: the TCP offset
    // bpf_skb_load_bytes(skb, R2, R10 - 4, 4): both ports to the stack
    a.mov64_reg(R1, R6);
    a.mov64_reg(R3, R10);
    a.alu64_imm(ADD, R3, -4);
    a.mov64_imm(R4, 4);
    a.call(SKB_LOAD_BYTES);
    a.jmp_imm(JNE, R0, 0, "drop");
    a.ldx(H, R0, R10, -4); // source port
    a.be16(R0);
    a.jmp_imm(JEQ, R0, port as i32, "keep");
    a.ldx(H, R0, R10, -2); // destination port
    a.be16(R0);
    a.jmp_imm(JEQ, R0, port as i32, "keep");
    a.label("drop");
    a.mov64_imm(R0, 0); // a socket filter returns bytes to keep: none
    a.exit();
    a.label("keep");
    a.mov64_imm(R0, -1); // 0xffffffff: the whole packet
    a.exit();
    a.finish()
}

/// The mistake the verifier catches in section 3.5: the second call passes
/// R1 again, but the first call has wiped R1 to R5.
pub fn broken_filter() -> Vec<Insn> {
    let mut a = Asm::new();
    for buf in [-4, -8] {
        a.mov64_imm(R2, 0);
        a.mov64_reg(R3, R10);
        a.alu64_imm(ADD, R3, buf);
        a.mov64_imm(R4, 4);
        a.call(SKB_LOAD_BYTES); // first time: R1 is still the packet
    }
    a.exit();
    a.finish()
}
