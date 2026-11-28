// eBPF instructions as the kernel reads them, and a tiny assembler that
// resolves jump labels, so programs can be written without counting by hand.
// Encoding: Documentation/bpf/standardization/instruction-set.rst.

/// One instruction: 8 bytes, little-endian on x86.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Insn {
    pub code: u8, // what to do: class in the low 3 bits, then op/size
    pub regs: u8, // destination register (low 4 bits), source (high 4)
    pub off: i16, // jump distance, or offset added to a memory address
    pub imm: i32, // a constant operand
}

impl Insn {
    pub fn dst(&self) -> usize {
        (self.regs & 0x0f) as usize
    }
    pub fn src(&self) -> usize {
        (self.regs >> 4) as usize
    }
    pub fn to_bytes(self) -> [u8; 8] {
        let [o0, o1] = self.off.to_le_bytes();
        let [i0, i1, i2, i3] = self.imm.to_le_bytes();
        [self.code, self.regs, o0, o1, i0, i1, i2, i3]
    }
}

// Registers. R10 is the read-only frame pointer (top of the 512-byte stack).
pub const R0: u8 = 0;
pub const R1: u8 = 1;
pub const R2: u8 = 2;
pub const R3: u8 = 3;
pub const R4: u8 = 4;
pub const R6: u8 = 6;
pub const R10: u8 = 10;

// Instruction classes (low 3 bits of code).
pub const LD: u8 = 0x00;
pub const LDX: u8 = 0x01;
pub const ST: u8 = 0x02;
pub const STX: u8 = 0x03;
pub const ALU: u8 = 0x04; // 32-bit arithmetic
pub const JMP: u8 = 0x05;
pub const ALU64: u8 = 0x07;

// Operand source (bit 3): the constant in imm, or the source register.
pub const K: u8 = 0x00;
pub const X: u8 = 0x08;

// ALU operations (high 4 bits).
pub const ADD: u8 = 0x00;
pub const SUB: u8 = 0x10;
pub const MUL: u8 = 0x20;
pub const OR: u8 = 0x40;
pub const AND: u8 = 0x50;
pub const LSH: u8 = 0x60;
pub const RSH: u8 = 0x70;
pub const XOR: u8 = 0xa0;
pub const MOV: u8 = 0xb0;
pub const END: u8 = 0xd0; // byte swap; with X set it means "to big-endian"

// Jump operations (high 4 bits).
pub const JA: u8 = 0x00;
pub const JEQ: u8 = 0x10;
pub const JGT: u8 = 0x20;
pub const JGE: u8 = 0x30;
pub const JSET: u8 = 0x40;
pub const JNE: u8 = 0x50;
pub const CALL: u8 = 0x80;
pub const EXIT: u8 = 0x90;
pub const JLT: u8 = 0xa0;
pub const JLE: u8 = 0xb0;

// Memory access sizes (bits 3-4) and mode (high 3 bits) for LDX/STX.
pub const W: u8 = 0x00;
pub const H: u8 = 0x08;
pub const B: u8 = 0x10;
pub const DW: u8 = 0x18;
pub const MEM: u8 = 0x60;

/// Helper number 26 in include/uapi/linux/bpf.h:
/// long bpf_skb_load_bytes(skb, u32 offset, void *to, u32 len)
pub const SKB_LOAD_BYTES: i32 = 26;

#[derive(Default)]
pub struct Asm {
    insns: Vec<Insn>,
    labels: Vec<(&'static str, usize)>,
    jumps: Vec<(usize, &'static str)>,
}

impl Asm {
    pub fn new() -> Self {
        Self::default()
    }
    fn emit(&mut self, code: u8, dst: u8, src: u8, off: i16, imm: i32) {
        self.insns.push(Insn { code, regs: src << 4 | dst, off, imm });
    }
    pub fn mov64_imm(&mut self, dst: u8, imm: i32) {
        self.emit(ALU64 | MOV | K, dst, 0, 0, imm);
    }
    pub fn mov64_reg(&mut self, dst: u8, src: u8) {
        self.emit(ALU64 | MOV | X, dst, src, 0, 0);
    }
    pub fn alu64_imm(&mut self, op: u8, dst: u8, imm: i32) {
        self.emit(ALU64 | op | K, dst, 0, 0, imm);
    }
    /// dst = *(size *)(src + off)
    pub fn ldx(&mut self, size: u8, dst: u8, src: u8, off: i16) {
        self.emit(LDX | MEM | size, dst, src, off, 0);
    }
    /// Swap the low 16 bits from network (big-endian) to host order.
    pub fn be16(&mut self, dst: u8) {
        self.emit(ALU | END | X, dst, 0, 0, 16);
    }
    pub fn jmp_imm(&mut self, op: u8, dst: u8, imm: i32, to: &'static str) {
        self.jumps.push((self.insns.len(), to));
        self.emit(JMP | op | K, dst, 0, 0, imm);
    }
    pub fn call(&mut self, helper: i32) {
        self.emit(JMP | CALL, 0, 0, 0, helper);
    }
    pub fn exit(&mut self) {
        self.emit(JMP | EXIT, 0, 0, 0, 0);
    }
    pub fn label(&mut self, name: &'static str) {
        self.labels.push((name, self.insns.len()));
    }
    /// Fill in jump distances: off counts from the instruction after the jump.
    pub fn finish(mut self) -> Vec<Insn> {
        for (at, name) in &self.jumps {
            let target = self.labels.iter().find(|l| l.0 == *name).unwrap().1;
            self.insns[*at].off = (target as i64 - *at as i64 - 1) as i16;
        }
        self.insns
    }
}
