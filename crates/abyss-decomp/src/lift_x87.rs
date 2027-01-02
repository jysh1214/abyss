//! x87 floating point (`long double` on x86-64).
//!
//! The register stack is modelled as it stands at each instruction: location
//! `X86_ST0 + i` holds st(i), and a push or pop moves every entry one place. What is
//! left of those moves after the usual clean-up is the arithmetic itself.

use crate::ir::*;
use crate::lift::Lifter;
use iced_x86::{Instruction, MemorySize, Mnemonic, OpKind, Register};

fn st(l: &mut Lifter, i: u32) -> V {
    l.get(X86_ST0 + i)
}

fn push(l: &mut Lifter, v: V) {
    for i in (1..8).rev() {
        let x = l.get(X86_ST0 + i - 1);
        l.set(X86_ST0 + i, x);
    }
    l.set(X86_ST0, v);
}

fn pop(l: &mut Lifter) {
    for i in 0..7 {
        let x = l.get(X86_ST0 + i + 1);
        l.set(X86_ST0 + i, x);
    }
    let empty = l.emit(Op::Undef, Ty::F80, &[]);
    l.set(X86_ST0 + 7, empty);
}

/// The memory operand as an x87 value: a float of any size, or an integer.
fn mem_value(l: &mut Lifter, ins: &Instruction) -> Option<V> {
    let a = l.x_ea(ins)?;
    Some(match ins.memory_size() {
        MemorySize::Float80 => l.load(a, Ty::F80),
        MemorySize::Float32 => {
            let v = l.load(a, Ty::F32);
            l.emit(Op::FConv, Ty::F80, &[v])
        }
        MemorySize::Float64 => {
            let v = l.load(a, Ty::F64);
            l.emit(Op::FConv, Ty::F80, &[v])
        }
        MemorySize::Int16 | MemorySize::Int32 | MemorySize::Int64 => {
            let v = l.load(a, Ty::int(ins.memory_size().size() as u32 * 8));
            l.emit(Op::SToF, Ty::F80, &[v])
        }
        _ => return None,
    })
}

/// Index of the stack register operand `i`.
fn sti(ins: &Instruction, i: u32) -> Option<u32> {
    if i < ins.op_count() && ins.op_kind(i) == OpKind::Register && ins.op_register(i).is_st() {
        Some(ins.op_register(i).number() as u32)
    } else {
        None
    }
}

fn constant(l: &mut Lifter, x: f64) -> V {
    let c = l.emit(Op::Const(x.to_bits()), Ty::F64, &[]);
    l.emit(Op::FConv, Ty::F80, &[c])
}

/// The condition codes C0..C3 an instruction leaves in the status word.
fn status(l: &mut Lifter, name: &str, args: &[V]) {
    let sw = l.intrin(name, Ty::I16, args);
    l.set(X86_FSW, sw);
}

pub(crate) fn lift_x87(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    use Mnemonic as M;
    let m = ins.mnemonic();
    let n = ins.op_count();
    let mem = n >= 1 && ins.op0_kind() == OpKind::Memory;
    match m {
        M::Wait | M::Fnop => {}
        M::Fld | M::Fild => {
            let v = if mem {
                mem_value(l, ins)?
            } else {
                let i = sti(ins, 0)?;
                st(l, i)
            };
            push(l, v);
        }
        M::Fldz => {
            let v = constant(l, 0.0);
            push(l, v);
        }
        M::Fld1 => {
            let v = constant(l, 1.0);
            push(l, v);
        }
        M::Fldpi | M::Fldl2e | M::Fldl2t | M::Fldlg2 | M::Fldln2 => {
            // The constant the processor holds, rounded as it rounds it.
            let name = format!("__{m:?}").to_lowercase();
            let v = l.intrin(&name, Ty::F80, &[]);
            push(l, v);
        }
        M::Fst | M::Fstp => {
            let v = st(l, 0);
            if mem {
                let a = l.x_ea(ins)?;
                let out = match ins.memory_size() {
                    MemorySize::Float80 => v,
                    MemorySize::Float32 => l.emit(Op::FConv, Ty::F32, &[v]),
                    MemorySize::Float64 => l.emit(Op::FConv, Ty::F64, &[v]),
                    _ => return None,
                };
                l.store(a, out);
            } else {
                let i = sti(ins, 0)?;
                l.set(X86_ST0 + i, v);
            }
            if m == M::Fstp {
                pop(l);
            }
        }
        M::Fist | M::Fistp | M::Fisttp => {
            if !mem {
                return None;
            }
            let ity = match ins.memory_size() {
                MemorySize::Int16 => Ty::I16,
                MemorySize::Int32 => Ty::I32,
                MemorySize::Int64 => Ty::I64,
                _ => return None,
            };
            let a = l.x_ea(ins)?;
            let v = st(l, 0);
            // fist rounds the way the control word says; fisttp always truncates.
            // (The rounding keeps its place among the changes to the control word.)
            let v = if m == M::Fisttp {
                v
            } else {
                l.intrin_se("rintl", Ty::F80, &[v])
            };
            let out = l.emit(Op::FToS, ity, &[v]);
            l.store(a, out);
            if m != M::Fist {
                pop(l);
            }
        }
        M::Fxch => {
            let i = sti(ins, 1).or_else(|| sti(ins, 0)).unwrap_or(1);
            let (a, b) = (st(l, 0), st(l, i));
            l.set(X86_ST0, b);
            l.set(X86_ST0 + i, a);
        }
        M::Fadd
        | M::Faddp
        | M::Fiadd
        | M::Fsub
        | M::Fsubp
        | M::Fisub
        | M::Fsubr
        | M::Fsubrp
        | M::Fisubr
        | M::Fmul
        | M::Fmulp
        | M::Fimul
        | M::Fdiv
        | M::Fdivp
        | M::Fidiv
        | M::Fdivr
        | M::Fdivrp
        | M::Fidivr => {
            // (destination, source): st(0) and the memory operand, or two registers.
            let (di, src) = if mem {
                (0, mem_value(l, ins)?)
            } else {
                let di = sti(ins, 0)?;
                let si = sti(ins, 1)?;
                (di, st(l, si))
            };
            let dst = st(l, di);
            let op = match m {
                M::Fadd | M::Faddp | M::Fiadd => Op::FAdd,
                M::Fmul | M::Fmulp | M::Fimul => Op::FMul,
                M::Fsub | M::Fsubp | M::Fisub | M::Fsubr | M::Fsubrp | M::Fisubr => Op::FSub,
                _ => Op::FDiv,
            };
            let reversed = matches!(
                m,
                M::Fsubr | M::Fsubrp | M::Fisubr | M::Fdivr | M::Fdivrp | M::Fidivr
            );
            let r = if reversed {
                l.emit(op, Ty::F80, &[src, dst])
            } else {
                l.emit(op, Ty::F80, &[dst, src])
            };
            l.set(X86_ST0 + di, r);
            if matches!(
                m,
                M::Faddp | M::Fsubp | M::Fsubrp | M::Fmulp | M::Fdivp | M::Fdivrp
            ) {
                pop(l);
            }
        }
        M::Fchs | M::Fabs | M::Fsqrt => {
            let a = st(l, 0);
            let op = match m {
                M::Fchs => Op::FNeg,
                M::Fabs => Op::FAbs,
                _ => Op::FSqrt,
            };
            let r = l.emit(op, Ty::F80, &[a]);
            l.set(X86_ST0, r);
        }
        M::Frndint => {
            let a = st(l, 0);
            let r = l.intrin_se("rintl", Ty::F80, &[a]);
            l.set(X86_ST0, r);
        }
        M::Fsin | M::Fcos | M::F2xm1 => {
            let a = st(l, 0);
            let name = match m {
                M::Fsin => "sinl",
                M::Fcos => "cosl",
                _ => "__f2xm1",
            };
            let r = l.intrin(name, Ty::F80, &[a]);
            l.set(X86_ST0, r);
        }
        M::Fscale | M::Fprem | M::Fprem1 => {
            // st(0) = f(st(0), st(1)); nothing is popped.
            let (a, b) = (st(l, 0), st(l, 1));
            let name = format!("__{m:?}").to_lowercase();
            let r = l.intrin(&name, Ty::F80, &[a, b]);
            l.set(X86_ST0, r);
            if m != M::Fscale {
                // C2 says whether the reduction is complete.
                status(l, &format!("{name}_status"), &[a, b]);
            }
        }
        M::Fpatan | M::Fyl2x | M::Fyl2xp1 => {
            // st(1) = f(st(1), st(0)), then pop.
            let (a, b) = (st(l, 1), st(l, 0));
            let name = if m == M::Fpatan {
                "atan2l".to_string()
            } else {
                format!("__{m:?}").to_lowercase()
            };
            let r = l.intrin(&name, Ty::F80, &[a, b]);
            l.set(X86_ST0 + 1, r);
            pop(l);
        }
        M::Fcomi | M::Fucomi | M::Fcomip | M::Fucomip => {
            let i = sti(ins, 1)?;
            let (a, b) = (st(l, 0), st(l, i));
            l.x_flags(FlagKind::FCmp, a, b);
            if matches!(m, M::Fcomip | M::Fucomip) {
                pop(l);
            }
        }
        M::Fcom | M::Fcomp | M::Fcompp | M::Fucom | M::Fucomp | M::Fucompp | M::Ficom | M::Ficomp => {
            // The result goes to the status word, to be fetched with fnstsw.
            let a = st(l, 0);
            let b = if mem {
                mem_value(l, ins)?
            } else {
                let i = sti(ins, 1).unwrap_or(1);
                st(l, i)
            };
            status(l, "__fcom", &[a, b]);
            match m {
                M::Fcomp | M::Fucomp | M::Ficomp => pop(l),
                M::Fcompp | M::Fucompp => {
                    pop(l);
                    pop(l);
                }
                _ => {}
            }
        }
        M::Ftst => {
            let a = st(l, 0);
            let z = constant(l, 0.0);
            status(l, "__fcom", &[a, z]);
        }
        M::Fxam => {
            let a = st(l, 0);
            status(l, "__fxam", &[a]);
        }
        M::Fnstsw => {
            let sw = l.get(X86_FSW);
            if mem {
                let a = l.x_ea(ins)?;
                l.store(a, sw);
            } else {
                l.x_wr_reg(Register::AX, sw)?;
            }
        }
        M::Fnstcw => {
            let a = l.x_ea(ins)?;
            let v = l.intrin_se("__fnstcw", Ty::I16, &[]);
            l.store(a, v);
        }
        M::Fldcw => {
            let a = l.x_ea(ins)?;
            let v = l.load(a, Ty::I16);
            l.intrin_se("__fldcw", Ty::Void, &[v]);
        }
        M::Fnstenv | M::Fldenv => {
            let a = l.x_ea(ins)?;
            let name = format!("__{m:?}").to_lowercase();
            l.intrin_se(&name, Ty::Void, &[a]);
        }
        M::Fnclex => {
            l.intrin_se("__fnclex", Ty::Void, &[]);
        }
        M::Fcmovb
        | M::Fcmove
        | M::Fcmovbe
        | M::Fcmovu
        | M::Fcmovnb
        | M::Fcmovne
        | M::Fcmovnbe
        | M::Fcmovnu => {
            let cc = match m {
                M::Fcmovb => Cc::B,
                M::Fcmove => Cc::E,
                M::Fcmovbe => Cc::Be,
                M::Fcmovu => Cc::P,
                M::Fcmovnb => Cc::Ae,
                M::Fcmovne => Cc::Ne,
                M::Fcmovnbe => Cc::A,
                _ => Cc::Np,
            };
            let i = sti(ins, 1)?;
            let (a, b) = (st(l, 0), st(l, i));
            let c = l.x_cond(cc);
            let r = l.emit(Op::Select, Ty::F80, &[c, b, a]);
            l.set(X86_ST0, r);
        }
        _ => return None,
    }
    Some(None)
}
