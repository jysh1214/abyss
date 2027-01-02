//! RV64GC semantics.

use crate::dis::Dec;
use crate::ir::*;
use crate::lift::Lifter;
use crate::rv::{Op as R, RvInsn};
use crate::InsnKind;

impl<'a> Lifter<'a> {
    fn r_get(&mut self, r: u8) -> V {
        if r == 0 {
            self.c(Ty::I64, 0)
        } else {
            self.get(r as u32)
        }
    }
    fn r_set(&mut self, r: u8, v: V) {
        if r != 0 {
            let v = if self.f.ty(v) == Ty::I64 {
                v
            } else {
                self.emit(Op::Sext, Ty::I64, &[v])
            };
            self.set(r as u32, v);
        }
    }
    fn r_get32(&mut self, r: u8) -> V {
        let v = self.r_get(r);
        self.emit(Op::Trunc, Ty::I32, &[v])
    }
    fn r_fget(&mut self, r: u8, fty: Ty) -> V {
        let v = self.get(LOC_FREG + r as u32);
        self.emit(Op::VecTo, fty, &[v])
    }
    fn r_fset(&mut self, r: u8, v: V) {
        let w = self.emit(Op::VecFrom, Ty::Vec, &[v]);
        self.set(LOC_FREG + r as u32, w);
    }
    fn r_addr(&mut self, base: u8, imm: i64) -> V {
        let b = self.r_get(base);
        if imm == 0 {
            b
        } else {
            let c = self.c(Ty::I64, imm as u64);
            self.bin(Op::Add, b, c)
        }
    }
    fn r_bool(&mut self, c: V) -> V {
        self.emit(Op::Zext, Ty::I64, &[c])
    }
}

pub(crate) fn lift_insn(l: &mut Lifter, i: &RvInsn, d: &Dec) -> Option<Option<V>> {
    let fty = if i.wide { Ty::F64 } else { Ty::F32 };
    match i.op {
        R::Invalid => return None,
        R::Vector => return crate::lift_rvv::lift_vector(l, i),
        R::Lui => {
            let v = l.c(Ty::I64, i.imm as u64);
            l.r_set(i.rd, v);
        }
        R::Auipc => {
            let v = l.emit(Op::Addr(l.addr.wrapping_add(i.imm as u64)), Ty::I64, &[]);
            l.r_set(i.rd, v);
        }
        R::Jal => {
            if i.rd != 0 {
                let t = d.target?;
                let tv = l.emit(Op::Addr(t), Ty::I64, &[]);
                l.call(tv, Some(t), false);
            }
        }
        R::Jalr => match d.kind {
            InsnKind::Ret | InsnKind::Jump => {}
            InsnKind::Call => {
                let t = d.target?;
                let tv = l.emit(Op::Addr(t), Ty::I64, &[]);
                l.call(tv, Some(t), false);
            }
            InsnKind::IndirectCall => {
                let t = l.r_addr(i.rs1, i.imm);
                l.call(t, None, false);
            }
            _ => {
                let t = l.r_addr(i.rs1, i.imm);
                return Some(Some(t));
            }
        },
        R::Beq | R::Bne | R::Blt | R::Bge | R::Bltu | R::Bgeu => {
            let a = l.r_get(i.rs1);
            let b = l.r_get(i.rs2);
            let c = match i.op {
                R::Beq => l.cmp(Op::Eq, a, b),
                R::Bne => l.cmp(Op::Ne, a, b),
                R::Blt => l.cmp(Op::Slt, a, b),
                R::Bge => l.cmp(Op::Sle, b, a),
                R::Bltu => l.cmp(Op::Ult, a, b),
                _ => l.cmp(Op::Ule, b, a),
            };
            return Some(Some(c));
        }
        R::Lb | R::Lh | R::Lw | R::Ld | R::Lbu | R::Lhu | R::Lwu => {
            let a = l.r_addr(i.rs1, i.imm);
            let (ty, signed) = match i.op {
                R::Lb => (Ty::I8, true),
                R::Lh => (Ty::I16, true),
                R::Lw => (Ty::I32, true),
                R::Ld => (Ty::I64, true),
                R::Lbu => (Ty::I8, false),
                R::Lhu => (Ty::I16, false),
                _ => (Ty::I32, false),
            };
            let v = l.load(a, ty);
            let e = if signed {
                l.sx(v, Ty::I64)
            } else {
                l.zx(v, Ty::I64)
            };
            l.r_set(i.rd, e);
        }
        R::Sb | R::Sh | R::Sw | R::Sd => {
            let a = l.r_addr(i.rs1, i.imm);
            let ty = match i.op {
                R::Sb => Ty::I8,
                R::Sh => Ty::I16,
                R::Sw => Ty::I32,
                _ => Ty::I64,
            };
            let v = l.r_get(i.rs2);
            let t = l.zx(v, ty);
            l.store(a, t);
        }
        R::Addi => {
            let v = if i.rs1 == 0 {
                l.c(Ty::I64, i.imm as u64)
            } else if i.imm == 0 {
                l.r_get(i.rs1)
            } else {
                let a = l.r_get(i.rs1);
                let c = l.c(Ty::I64, i.imm as u64);
                l.bin(Op::Add, a, c)
            };
            l.r_set(i.rd, v);
        }
        R::Slti | R::Sltiu => {
            let a = l.r_get(i.rs1);
            let c = l.c(Ty::I64, i.imm as u64);
            let b = l.cmp(if i.op == R::Slti { Op::Slt } else { Op::Ult }, a, c);
            let v = l.r_bool(b);
            l.r_set(i.rd, v);
        }
        R::Xori | R::Ori | R::Andi | R::Slli | R::Srli | R::Srai => {
            let a = l.r_get(i.rs1);
            let v = if i.op == R::Xori && i.imm == -1 {
                l.un(Op::Not, a)
            } else {
                let c = l.c(Ty::I64, i.imm as u64);
                let op = match i.op {
                    R::Xori => Op::Xor,
                    R::Ori => Op::Or,
                    R::Andi => Op::And,
                    R::Slli => Op::Shl,
                    R::Srli => Op::LShr,
                    _ => Op::AShr,
                };
                l.bin(op, a, c)
            };
            l.r_set(i.rd, v);
        }
        R::Add
        | R::Sub
        | R::Sll
        | R::Xor
        | R::Srl
        | R::Sra
        | R::Or
        | R::And
        | R::Mul
        | R::Mulh
        | R::Mulhsu
        | R::Mulhu
        | R::Div
        | R::Divu
        | R::Rem
        | R::Remu => {
            let b = l.r_get(i.rs2);
            let v = if i.op == R::Sub && i.rs1 == 0 {
                l.un(Op::Neg, b)
            } else if i.op == R::Add && i.rs1 == 0 {
                b
            } else {
                let a = l.r_get(i.rs1);
                let op = match i.op {
                    R::Add => Op::Add,
                    R::Sub => Op::Sub,
                    R::Sll => Op::Shl,
                    R::Xor => Op::Xor,
                    R::Srl => Op::LShr,
                    R::Sra => Op::AShr,
                    R::Or => Op::Or,
                    R::And => Op::And,
                    R::Mul => Op::Mul,
                    R::Mulh => Op::MulHS,
                    R::Mulhsu => Op::MulHSU,
                    R::Mulhu => Op::MulHU,
                    R::Div => Op::SDiv,
                    R::Divu => Op::UDiv,
                    R::Rem => Op::SRem,
                    _ => Op::URem,
                };
                l.bin(op, a, b)
            };
            l.r_set(i.rd, v);
        }
        R::Slt | R::Sltu => {
            let a = l.r_get(i.rs1);
            let b = l.r_get(i.rs2);
            let c = l.cmp(if i.op == R::Slt { Op::Slt } else { Op::Ult }, a, b);
            let v = l.r_bool(c);
            l.r_set(i.rd, v);
        }
        R::Addiw | R::Slliw | R::Srliw | R::Sraiw => {
            let a = l.r_get32(i.rs1);
            let v = if i.op == R::Addiw && i.imm == 0 {
                a
            } else {
                let c = l.c(Ty::I32, i.imm as u64);
                let op = match i.op {
                    R::Addiw => Op::Add,
                    R::Slliw => Op::Shl,
                    R::Srliw => Op::LShr,
                    _ => Op::AShr,
                };
                l.bin(op, a, c)
            };
            l.r_set(i.rd, v);
        }
        R::Addw
        | R::Subw
        | R::Sllw
        | R::Srlw
        | R::Sraw
        | R::Mulw
        | R::Divw
        | R::Divuw
        | R::Remw
        | R::Remuw => {
            let b = l.r_get32(i.rs2);
            let v = if i.op == R::Subw && i.rs1 == 0 {
                l.un(Op::Neg, b)
            } else {
                let a = l.r_get32(i.rs1);
                let op = match i.op {
                    R::Addw => Op::Add,
                    R::Subw => Op::Sub,
                    R::Sllw => Op::Shl,
                    R::Srlw => Op::LShr,
                    R::Sraw => Op::AShr,
                    R::Mulw => Op::Mul,
                    R::Divw => Op::SDiv,
                    R::Divuw => Op::UDiv,
                    R::Remw => Op::SRem,
                    _ => Op::URem,
                };
                l.bin(op, a, b)
            };
            l.r_set(i.rd, v);
        }
        R::Fence | R::FenceTso | R::FenceI => {
            let name = match i.op {
                R::Fence => "__fence",
                R::FenceTso => "__fence_tso",
                _ => "__fence_i",
            };
            l.intrin_se(name, Ty::Void, &[]);
        }
        R::Ecall => {
            let sp = l.get(2);
            let t = l.emit(Op::Const(0), Ty::I64, &[]);
            let mut args = vec![t, sp];
            for r in [17u32, 10, 11, 12, 13, 14, 15] {
                args.push(l.get(r));
            }
            let call = l.emit_vec(Op::Call, Ty::I64, args);
            l.f.calls.insert(
                call,
                CallInfo {
                    nint: 7,
                    nfp: 0,
                    pruned: false,
                    sig: None,
                    tail: false,
                    target_addr: None,
                    sp_off: None,
                    known: None,
                },
            );
            l.f.syscalls.insert(call);
            l.set(10, call);
        }
        R::Ebreak | R::Unimp => {
            l.intrin_se("__builtin_trap", Ty::Void, &[]);
        }
        // Reading `vl`: what the last vsetvli (or a load that stopped early) set.
        R::Csrrs if i.aux == 0xc20 && i.rs1 == 0 => {
            let v = l.get(LOC_VL);
            l.r_set(i.rd, v);
        }
        R::Csrrw | R::Csrrs | R::Csrrc | R::Csrrwi | R::Csrrsi | R::Csrrci => {
            let csr = match i.aux {
                1 => "fflags".to_string(),
                2 => "frm".to_string(),
                3 => "fcsr".to_string(),
                0xc00 => "cycle".to_string(),
                0xc01 => "time".to_string(),
                0xc02 => "instret".to_string(),
                0xc20 => "vl".to_string(),
                0xc21 => "vtype".to_string(),
                0xc22 => "vlenb".to_string(),
                n => format!("{n:#x}"),
            };
            let (kind, imm) = match i.op {
                R::Csrrw => ("w", false),
                R::Csrrs => ("s", false),
                R::Csrrc => ("c", false),
                R::Csrrwi => ("w", true),
                R::Csrrsi => ("s", true),
                _ => ("c", true),
            };
            let src = if imm {
                l.c(Ty::I64, i.imm as u64)
            } else {
                l.r_get(i.rs1)
            };
            let name = format!("__csrr{kind}_{csr}");
            let v = l.intrin_se(&name, Ty::I64, &[src]);
            l.r_set(i.rd, v);
        }
        R::Lr
        | R::Sc
        | R::Amoswap
        | R::Amoadd
        | R::Amoxor
        | R::Amoand
        | R::Amoor
        | R::Amomin
        | R::Amomax
        | R::Amominu
        | R::Amomaxu => {
            let ty = if i.wide { Ty::I64 } else { Ty::I32 };
            let sfx = if i.wide { "d" } else { "w" };
            let base = match i.op {
                R::Lr => "lr",
                R::Sc => "sc",
                R::Amoswap => "amoswap",
                R::Amoadd => "amoadd",
                R::Amoxor => "amoxor",
                R::Amoand => "amoand",
                R::Amoor => "amoor",
                R::Amomin => "amomin",
                R::Amomax => "amomax",
                R::Amominu => "amominu",
                _ => "amomaxu",
            };
            let name = format!("__{base}_{sfx}");
            let a = l.r_get(i.rs1);
            let v = if i.op == R::Lr {
                l.intrin_se(&name, ty, &[a])
            } else {
                let s = l.r_get(i.rs2);
                let s = l.zx(s, ty);
                l.intrin_se(&name, ty, &[a, s])
            };
            l.r_set(i.rd, v);
        }
        R::Fl => {
            let a = l.r_addr(i.rs1, i.imm);
            let v = l.load(a, fty);
            l.r_fset(i.rd, v);
        }
        R::Fs => {
            let a = l.r_addr(i.rs1, i.imm);
            let v = l.r_fget(i.rs2, fty);
            l.store(a, v);
        }
        R::Fmadd | R::Fmsub | R::Fnmsub | R::Fnmadd => {
            let a = l.r_fget(i.rs1, fty);
            let b = l.r_fget(i.rs2, fty);
            let c = l.r_fget(i.rs3, fty);
            let name = if i.wide { "fma" } else { "fmaf" };
            let v = match i.op {
                R::Fmadd => l.intrin(name, fty, &[a, b, c]),
                R::Fmsub => {
                    let nc = l.emit(Op::FNeg, fty, &[c]);
                    l.intrin(name, fty, &[a, b, nc])
                }
                R::Fnmsub => {
                    let na = l.emit(Op::FNeg, fty, &[a]);
                    l.intrin(name, fty, &[na, b, c])
                }
                _ => {
                    let r = l.intrin(name, fty, &[a, b, c]);
                    l.emit(Op::FNeg, fty, &[r])
                }
            };
            l.r_fset(i.rd, v);
        }
        R::Fadd | R::Fsub | R::Fmul | R::Fdiv => {
            let a = l.r_fget(i.rs1, fty);
            let b = l.r_fget(i.rs2, fty);
            let op = match i.op {
                R::Fadd => Op::FAdd,
                R::Fsub => Op::FSub,
                R::Fmul => Op::FMul,
                _ => Op::FDiv,
            };
            let v = l.emit(op, fty, &[a, b]);
            l.r_fset(i.rd, v);
        }
        R::Fsqrt => {
            let a = l.r_fget(i.rs1, fty);
            let v = l.emit(Op::FSqrt, fty, &[a]);
            l.r_fset(i.rd, v);
        }
        R::Fsgnj | R::Fsgnjn | R::Fsgnjx => {
            if i.rs1 == i.rs2 {
                match i.op {
                    R::Fsgnj => {
                        let v = l.get(LOC_FREG + i.rs1 as u32);
                        l.set(LOC_FREG + i.rd as u32, v);
                    }
                    R::Fsgnjn => {
                        let a = l.r_fget(i.rs1, fty);
                        let v = l.emit(Op::FNeg, fty, &[a]);
                        l.r_fset(i.rd, v);
                    }
                    _ => {
                        let a = l.r_fget(i.rs1, fty);
                        let v = l.emit(Op::FAbs, fty, &[a]);
                        l.r_fset(i.rd, v);
                    }
                }
            } else {
                let a = l.r_fget(i.rs1, fty);
                let b = l.r_fget(i.rs2, fty);
                let v = match i.op {
                    R::Fsgnj => {
                        l.intrin(if i.wide { "copysign" } else { "copysignf" }, fty, &[a, b])
                    }
                    R::Fsgnjn => {
                        let nb = l.emit(Op::FNeg, fty, &[b]);
                        l.intrin(if i.wide { "copysign" } else { "copysignf" }, fty, &[a, nb])
                    }
                    _ => l.intrin(if i.wide { "__fsgnjx" } else { "__fsgnjxf" }, fty, &[a, b]),
                };
                l.r_fset(i.rd, v);
            }
        }
        R::Fmin | R::Fmax => {
            let a = l.r_fget(i.rs1, fty);
            let b = l.r_fget(i.rs2, fty);
            let name = match (i.op, i.wide) {
                (R::Fmin, true) => "fmin",
                (R::Fmin, false) => "fminf",
                (_, true) => "fmax",
                _ => "fmaxf",
            };
            let v = l.intrin(name, fty, &[a, b]);
            l.r_fset(i.rd, v);
        }
        R::FcvtToInt => {
            let a = l.r_fget(i.rs1, fty);
            let (ity, unsigned) = match i.imm {
                0 => (Ty::I32, false),
                1 => (Ty::I32, true),
                2 => (Ty::I64, false),
                _ => (Ty::I64, true),
            };
            let v = if i.rm == 1 {
                l.emit(if unsigned { Op::FToU } else { Op::FToS }, ity, &[a])
            } else {
                let name = format!(
                    "__fcvt_{}{}_{}",
                    if ity == Ty::I32 { "w" } else { "l" },
                    if unsigned { "u" } else { "" },
                    crate::rv::format(i, 0, crate::rv::Style::NoAlias)
                        .rsplit(' ')
                        .next()
                        .unwrap_or("dyn")
                );
                l.intrin(&name, ity, &[a])
            };
            l.r_set(i.rd, v);
        }
        R::FcvtFromInt => {
            let (ity, unsigned) = match i.imm {
                0 => (Ty::I32, false),
                1 => (Ty::I32, true),
                2 => (Ty::I64, false),
                _ => (Ty::I64, true),
            };
            let a = l.r_get(i.rs1);
            let a = l.zx(a, ity);
            let v = l.emit(if unsigned { Op::UToF } else { Op::SToF }, fty, &[a]);
            l.r_fset(i.rd, v);
        }
        R::FcvtFF => {
            let from = if i.wide { Ty::F32 } else { Ty::F64 };
            let a = l.r_fget(i.rs1, from);
            let v = l.emit(Op::FConv, fty, &[a]);
            l.r_fset(i.rd, v);
        }
        R::FmvToInt => {
            let a = l.r_fget(i.rs1, fty);
            let v = l.emit(Op::Bitcast, if i.wide { Ty::I64 } else { Ty::I32 }, &[a]);
            l.r_set(i.rd, v);
        }
        R::FmvFromInt => {
            let a = l.r_get(i.rs1);
            let a = l.zx(a, if i.wide { Ty::I64 } else { Ty::I32 });
            let v = l.emit(Op::Bitcast, fty, &[a]);
            l.r_fset(i.rd, v);
        }
        R::Feq | R::Flt | R::Fle => {
            let a = l.r_fget(i.rs1, fty);
            let b = l.r_fget(i.rs2, fty);
            let op = match i.op {
                R::Feq => Op::FEq,
                R::Flt => Op::FLt,
                _ => Op::FLe,
            };
            let c = l.emit(op, Ty::I1, &[a, b]);
            let v = l.r_bool(c);
            l.r_set(i.rd, v);
        }
        R::Fclass => {
            let a = l.r_fget(i.rs1, fty);
            let v = l.intrin(if i.wide { "__fclass" } else { "__fclassf" }, Ty::I64, &[a]);
            l.r_set(i.rd, v);
        }
    }
    Some(None)
}
