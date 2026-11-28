// A toy verifier for chapter 3's machine: the instructions its interpreter
// runs (ALU, byte swap, stack loads and stores, jumps, one helper, exit).
// It proves, without running the program, what the interpreter checks
// while running it: every register is written before it is read, every
// stack access is inside the 512 bytes and reads only bytes written
// before, the helper gets the packet, a stack buffer and a size that fits,
// and every path ends in exit.
use sockfilter::insn::*;
use std::collections::HashSet;

const STACK: i64 = 512;

/// What we know about a register.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Reg {
    Uninit,
    Scalar(u64, u64), // a number between min and max (unsigned)
    Ctx,              // the packet: struct __sk_buff *
    Stack(i64),       // R10 + offset, offset known exactly
}
use Reg::*;

const ANY: Reg = Scalar(0, u64::MAX);

#[derive(Clone, PartialEq, Eq, Hash)]
struct State {
    regs: [Reg; 11],
    init: [bool; STACK as usize], // which stack bytes hold data
}

pub struct Report {
    pub processed: usize, // instructions walked, over all paths
    pub pruned: usize,    // paths dropped because we had seen that state
}

pub fn verify(prog: &[Insn]) -> Result<Report, String> {
    check_cfg(prog)?;
    let mut regs = [Uninit; 11];
    regs[1] = Ctx;
    regs[10] = Stack(0);
    let start = State { regs, init: [false; STACK as usize] };
    let mut todo = vec![(0usize, start)];
    let mut seen = HashSet::new();
    let mut rep = Report { processed: 0, pruned: 0 };
    while let Some((mut pc, mut s)) = todo.pop() {
        loop {
            // The real verifier prunes a state that is *within* one it has
            // proven safe; we only prune exact repeats.
            if !seen.insert((pc, s.clone())) {
                rep.pruned += 1;
                break;
            }
            rep.processed += 1;
            match step(prog, pc, &mut s)? {
                Next::Fall => pc += 1,
                Next::Goto(t) => pc = t,
                Next::Both(t, taken) => {
                    todo.push((t, taken));
                    pc += 1;
                }
                Next::Exit => break,
            }
        }
    }
    Ok(rep)
}

enum Next {
    Fall,
    Goto(usize),
    Both(usize, State), // the other branch, to walk later
    Exit,
}

/// Pass 1: look only at the shape. No loops, no jumps out of the program,
/// no falling off the end, no instruction that can't be reached.
fn check_cfg(prog: &[Insn]) -> Result<(), String> {
    // 0: not visited, 1: on the current path, 2: done
    fn walk(prog: &[Insn], pc: usize, color: &mut [u8]) -> Result<(), String> {
        color[pc] = 1;
        for next in successors(prog, pc)? {
            match color[next] {
                0 => walk(prog, next, color)?,
                1 => return Err(format!("back-edge from insn {pc} to {next}")),
                _ => {}
            }
        }
        color[pc] = 2;
        Ok(())
    }
    let mut color = vec![0u8; prog.len()];
    walk(prog, 0, &mut color)?;
    match color.iter().position(|&c| c == 0) {
        Some(pc) => Err(format!("unreachable insn {pc}")),
        None => Ok(()),
    }
}

fn successors(prog: &[Insn], pc: usize) -> Result<Vec<usize>, String> {
    let i = prog[pc];
    let (class, op) = (i.code & 0x07, i.code & 0xf0);
    let mut next = vec![];
    if class == JMP && op == EXIT {
        return Ok(next);
    }
    if class == JMP && op != CALL {
        let t = pc as i64 + 1 + i.off as i64;
        if t < 0 || t >= prog.len() as i64 {
            return Err(format!("jump out of range from insn {pc} to {t}"));
        }
        next.push(t as usize);
        if op == JA {
            return Ok(next);
        }
    }
    if pc + 1 == prog.len() {
        return Err(format!("insn {pc} falls off the end of the program"));
    }
    next.push(pc + 1);
    Ok(next)
}

fn read(s: &State, r: usize) -> Result<Reg, String> {
    match s.regs[r] {
        Uninit => Err(format!("R{r} !read_ok")),
        v => Ok(v),
    }
}

/// Pass 2, one instruction: check it against the state, update the state.
fn step(prog: &[Insn], pc: usize, s: &mut State) -> Result<Next, String> {
    let i = prog[pc];
    let at = |m: String| format!("insn {pc}: {m}");
    let (dst, class, op) = (i.dst(), i.code & 0x07, i.code & 0xf0);
    // The second operand: a register, or the constant (sign-extended).
    let reg_src = matches!(class, ALU | ALU64 | JMP) && op != END;
    let x = if reg_src && i.code & X != 0 {
        read(s, i.src()).map_err(at)?
    } else {
        Scalar(i.imm as i64 as u64, i.imm as i64 as u64)
    };
    match class {
        ALU64 | ALU => {
            if dst == 10 {
                return Err(at("frame pointer is read only".into()));
            }
            let d = if op == MOV { Uninit } else { read(s, dst).map_err(at)? };
            let mut v = alu(op, i, d, x).map_err(at)?;
            if class == ALU {
                v = match v {
                    Scalar(_, hi) if hi <= u32::MAX as u64 => v,
                    Scalar(..) => Scalar(0, u32::MAX as u64),
                    _ => return Err(at("32-bit pointer arithmetic".into())),
                };
            }
            s.regs[dst] = v;
        }
        LDX => {
            let off = stack_slot(s, i.src(), i.off, size(i.code)).map_err(at)?;
            for b in off..off + size(i.code) {
                if !s.init[b] {
                    return Err(at(format!("read of unwritten stack, fp{}",
                                          b as i64 - STACK)));
                }
            }
            s.regs[dst] = Scalar(0, u64::MAX >> (64 - 8 * size(i.code)));
        }
        ST | STX => {
            if class == STX {
                read(s, i.src()).map_err(at)?; // we forget what it was
            }
            let off = stack_slot(s, dst, i.off, size(i.code)).map_err(at)?;
            s.init[off..off + size(i.code)].fill(true);
        }
        JMP => match op {
            EXIT => {
                return match read(s, 0).map_err(at)? {
                    Scalar(..) => Ok(Next::Exit),
                    _ => Err(at("R0 leaks a pointer".into())),
                }
            }
            CALL => {
                call(s, i.imm).map_err(at)?;
            }
            JA => return Ok(Next::Goto(jump_target(pc, i))),
            _ => return branch(s, pc, i, x).map_err(at),
        },
        _ => return Err(at(format!("unknown opcode {:#04x}", i.code))),
    }
    Ok(Next::Fall)
}

/// Index into `init` of a stack access through register `r`, if in bounds.
fn stack_slot(s: &State, r: usize, off: i16, n: usize)
    -> Result<usize, String> {
    let Stack(base) = read(s, r)? else {
        return Err(format!("R{r} is not a stack pointer"));
    };
    let a = base + off as i64;
    if a < -STACK || a + n as i64 > 0 {
        return Err(format!("stack access out of bounds: fp{a}, {n} bytes"));
    }
    Ok((a + STACK) as usize)
}

fn alu(op: u8, i: Insn, d: Reg, x: Reg) -> Result<Reg, String> {
    Ok(match (op, d, x) {
        (MOV, _, v) => v,
        // A stack pointer may move by a known constant, nothing else.
        (ADD, Stack(o), Scalar(k, k2)) if k == k2 => Stack(o + k as i64),
        (SUB, Stack(o), Scalar(k, k2)) if k == k2 => Stack(o - k as i64),
        (END, Scalar(lo, hi), _) => match i.imm {
            16 if lo == hi => {
                let v = (lo as u16).swap_bytes() as u64;
                Scalar(v, v)
            }
            16 => Scalar(0, 0xffff),
            32 => Scalar(0, u32::MAX as u64),
            _ => ANY,
        },
        (_, Scalar(a, b), Scalar(c, d)) => scalar(op, (a, b), (c, d)),
        _ => return Err(format!("{d:?} {op:#04x} {x:?}: pointer arithmetic")),
    })
}

/// Range arithmetic: the result is any value the operation could produce.
fn scalar(op: u8, (a, b): (u64, u64), (c, d): (u64, u64)) -> Reg {
    let pair = |lo: Option<u64>, hi: Option<u64>| match (lo, hi) {
        (Some(lo), Some(hi)) => Scalar(lo, hi),
        _ => ANY, // it might wrap around: we know nothing
    };
    match op {
        ADD => pair(a.checked_add(c), b.checked_add(d)),
        SUB if a >= d => Scalar(a - d, b - c),
        MUL => pair(a.checked_mul(c), b.checked_mul(d)),
        AND => Scalar(0, b.min(d)),
        LSH if c == d && c < 64 && b.leading_zeros() as u64 >= c => {
            Scalar(a << c, b << c)
        }
        RSH if c == d && c < 64 => Scalar(a >> c, b >> c),
        _ => ANY, // OR, XOR, ...: we don't track them
    }
}

/// bpf_skb_load_bytes(skb, offset, to, len): the only helper we know.
fn call(s: &mut State, helper: i32) -> Result<(), String> {
    if helper != SKB_LOAD_BYTES {
        return Err(format!("unknown helper {helper}"));
    }
    if read(s, 1)? != Ctx {
        return Err("R1 must be the packet (ctx)".into());
    }
    let (Scalar(..), Scalar(lo, hi)) = (read(s, 2)?, read(s, 4)?) else {
        return Err("R2 (offset) and R4 (length) must be numbers".into());
    };
    if lo == 0 || hi > STACK as u64 {
        return Err(format!("R4 might be 0 or too big: [{lo}, {hi}]"));
    }
    // The helper may write up to hi bytes, and surely writes lo of them.
    let off = stack_slot(s, 3, 0, hi as usize)?;
    s.init[off..off + lo as usize].fill(true);
    s.regs[0] = ANY;
    s.regs[1..=5].fill(Uninit); // the calling convention
    Ok(())
}

/// A conditional jump: walk the branches the values allow, each with
/// what the comparison taught us about dst.
fn branch(s: &mut State, pc: usize, i: Insn, x: Reg) -> Result<Next, String> {
    let dst = i.dst();
    let (Scalar(lo, hi), Scalar(k, k2)) = (read(s, dst)?, x) else {
        return Err("comparison involving a pointer".into());
    };
    let target = jump_target(pc, i);
    if k != k2 {
        // Against a register we know only a range of: learn nothing.
        return Ok(Next::Both(target, s.clone()));
    }
    let set = |st: &mut State, (a, b): (u64, u64)| st.regs[dst] = Scalar(a, b);
    Ok(match split(i.code & 0xf0, lo, hi, k)? {
        (Some(yes), Some(no)) => {
            let mut taken = s.clone();
            set(&mut taken, yes);
            set(s, no);
            Next::Both(target, taken)
        }
        (Some(yes), None) => {
            set(s, yes);
            Next::Goto(target)
        }
        (None, Some(no)) => {
            set(s, no);
            Next::Fall
        }
        (None, None) => unreachable!(),
    })
}

fn jump_target(pc: usize, i: Insn) -> usize {
    (pc as i64 + 1 + i.off as i64) as usize
}

/// The range of dst if the jump is taken, and if it is not (None: can't be).
type Split = (Option<(u64, u64)>, Option<(u64, u64)>);
fn split(op: u8, lo: u64, hi: u64, k: u64) -> Result<Split, String> {
    let r = |a: u64, b: u64| (a <= b).then_some((a, b));
    Ok(match op {
        JEQ => (r(k.max(lo), k.min(hi)), ne(lo, hi, k)),
        JNE => (ne(lo, hi, k), r(k.max(lo), k.min(hi))),
        JGT => (r(lo.max(k.saturating_add(1)), hi), r(lo, hi.min(k))),
        JGE => (r(lo.max(k), hi), below(lo, hi, k)),
        JLT => (below(lo, hi, k), r(lo.max(k), hi)),
        JLE => (r(lo, hi.min(k)), r(lo.max(k.saturating_add(1)), hi)),
        JSET if lo == hi => match lo & k {
            0 => (None, Some((lo, hi))),
            _ => (Some((lo, hi)), None),
        },
        JSET => (Some((lo, hi)), Some((lo, hi))),
        _ => return Err(format!("jump op {op:#04x} not supported")),
    })
}

/// The part of the range below k.
fn below(lo: u64, hi: u64, k: u64) -> Option<(u64, u64)> {
    (k > lo).then(|| (lo, hi.min(k - 1)))
}

/// The range minus one value, when it shrinks; None if it was only that.
fn ne(lo: u64, hi: u64, k: u64) -> Option<(u64, u64)> {
    match (lo == k, hi == k) {
        (true, true) => None,
        (true, false) => Some((lo + 1, hi)),
        (false, true) => Some((lo, hi - 1)),
        _ => Some((lo, hi)),
    }
}

/// Access size from the opcode's size bits: W (0x00), H, B, DW (0x18).
fn size(code: u8) -> usize {
    [4, 2, 1, 8][(code >> 3 & 3) as usize]
}
