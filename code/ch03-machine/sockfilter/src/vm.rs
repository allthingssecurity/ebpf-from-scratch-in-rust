// An interpreter for the eBPF instructions chapter 3's filter uses: 64- and
// 32-bit arithmetic, byte swaps, loads and stores on the stack, jumps, one
// helper (bpf_skb_load_bytes) and exit. It checks every memory access as it
// runs; the kernel instead proves them safe before the first run (ch. 4).
use crate::insn::*;

const STACK_SIZE: u64 = 512;
// Made-up addresses. A program only sees these numbers in registers and
// never learns where anything really lives.
const STACK_BASE: u64 = 0x1000_0000;
const CTX: u64 = 0xc000_0000; // what R1 holds on entry: "the packet"
const CLOBBERED: u64 = 0xdead_beef_dead_beef;
const MAX_STEPS: usize = 100_000; // no verifier here, so guard against loops
const EFAULT: i64 = 14;

pub struct Vm<'a> {
    pub regs: [u64; 11],
    stack: [u8; STACK_SIZE as usize],
    packet: &'a [u8],
    pub steps: usize,
}

impl<'a> Vm<'a> {
    pub fn new(packet: &'a [u8]) -> Self {
        let mut regs = [0; 11];
        regs[1] = CTX;
        regs[10] = STACK_BASE + STACK_SIZE; // the stack grows down from R10
        let stack = [0; STACK_SIZE as usize];
        Vm { regs, stack, packet, steps: 0 }
    }

    /// Run until exit; return R0.
    pub fn run(&mut self, prog: &[Insn]) -> Result<u64, String> {
        let mut pc = 0usize;
        loop {
            let Some(&i) = prog.get(pc) else {
                return Err(format!("pc {pc}: past the end"));
            };
            self.steps += 1;
            if self.steps > MAX_STEPS {
                return Err("too many steps".into());
            }
            pc += 1;
            let (dst, class) = (i.dst(), i.code & 0x07);
            if dst > 10 || i.src() > 10 {
                return Err(format!("pc {}: bad register", pc - 1));
            }
            // The second operand: a register or the constant.
            let x = if i.code & X != 0 {
                self.regs[i.src()]
            } else {
                i.imm as i64 as u64 // sign-extended, as the kernel does
            };
            match class {
                ALU64 | ALU => {
                    if dst == 10 {
                        return Err("R10 is read-only".into());
                    }
                    let v = self.alu(i, x)?;
                    // 32-bit ops zero the upper half of the destination.
                    let v = if class == ALU { v as u32 as u64 } else { v };
                    self.regs[dst] = v;
                }
                LDX => {
                    let addr = self.regs[i.src()].wrapping_add(i.off as u64);
                    self.regs[dst] = self.load(addr, size(i.code))?;
                }
                STX | ST => {
                    let addr = self.regs[dst].wrapping_add(i.off as u64);
                    let v = if class == STX { self.regs[i.src()] } else { x };
                    self.store(addr, size(i.code), v)?;
                }
                JMP => match i.code & 0xf0 {
                    EXIT => return Ok(self.regs[0]),
                    CALL => self.call(i.imm)?,
                    op => {
                        if jump(op, self.regs[dst], x)? {
                            pc = (pc as i64 + i.off as i64) as usize;
                        }
                    }
                },
                _ => return Err(format!("pc {}: code {:#04x}", pc - 1, i.code)),
            }
        }
    }

    fn alu(&self, i: Insn, x: u64) -> Result<u64, String> {
        let d = self.regs[i.dst()];
        Ok(match i.code & 0xf0 {
            ADD => d.wrapping_add(x),
            SUB => d.wrapping_sub(x),
            MUL => d.wrapping_mul(x),
            OR => d | x,
            AND => d & x,
            XOR => d ^ x,
            LSH => d << (x & 63),
            RSH => d >> (x & 63),
            MOV => x,
            // to big-endian: on our little-endian x86 that is a swap
            END if i.code & X != 0 => match i.imm {
                16 => (d as u16).swap_bytes() as u64,
                32 => (d as u32).swap_bytes() as u64,
                64 => d.swap_bytes(),
                _ => return Err("bad swap width".into()),
            },
            op => return Err(format!("ALU op {op:#04x} not supported")),
        })
    }

    /// Translate a made-up address into an index in our stack array.
    fn stack_index(&self, addr: u64, len: u64) -> Result<usize, String> {
        let end = addr.saturating_add(len);
        if addr < STACK_BASE || end > STACK_BASE + STACK_SIZE {
            return Err(format!("access to {addr:#x} outside the stack"));
        }
        Ok((addr - STACK_BASE) as usize)
    }

    fn load(&self, addr: u64, len: u64) -> Result<u64, String> {
        let at = self.stack_index(addr, len)?;
        let mut b = [0u8; 8];
        b[..len as usize].copy_from_slice(&self.stack[at..at + len as usize]);
        Ok(u64::from_le_bytes(b))
    }

    fn store(&mut self, addr: u64, len: u64, v: u64) -> Result<(), String> {
        let at = self.stack_index(addr, len)?;
        let b = v.to_le_bytes();
        self.stack[at..at + len as usize].copy_from_slice(&b[..len as usize]);
        Ok(())
    }

    /// Helpers take arguments in R1-R5, return in R0, and leave R1-R5
    /// unusable. We poison them so a program that reuses them goes wrong.
    fn call(&mut self, helper: i32) -> Result<(), String> {
        if helper != SKB_LOAD_BYTES {
            return Err(format!("helper {helper} not supported"));
        }
        let [_, ctx, off, to, len] = [0, 1, 2, 3, 4].map(|r| self.regs[r]);
        if ctx != CTX {
            return Err("bpf_skb_load_bytes: R1 is not the packet".into());
        }
        let at = self.stack_index(to, len)?;
        let (off, n) = (off as u32 as usize, len as usize);
        self.regs[0] = match self.packet.get(off..off + n) {
            Some(bytes) => {
                self.stack[at..at + n].copy_from_slice(bytes);
                0
            }
            None => {
                // The kernel zeroes the buffer when the packet is too short.
                self.stack[at..at + n].fill(0);
                -EFAULT as u64
            }
        };
        self.regs[1..=5].fill(CLOBBERED);
        Ok(())
    }
}

fn size(code: u8) -> u64 {
    match code & 0x18 {
        B => 1,
        H => 2,
        W => 4,
        _ => 8, // DW
    }
}

fn jump(op: u8, d: u64, x: u64) -> Result<bool, String> {
    Ok(match op {
        JA => true,
        JEQ => d == x,
        JNE => d != x,
        JGT => d > x,
        JGE => d >= x,
        JLT => d < x,
        JLE => d <= x,
        JSET => d & x != 0,
        _ => return Err(format!("jump op {op:#04x} not supported")),
    })
}
