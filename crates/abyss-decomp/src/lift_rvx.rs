//! Semantics of the scalar RVA23 extensions decoded in `rvx.rs`. Bit manipulation and
//! conditional zeroing are ordinary expressions; the hints and cache-block operations
//! are named statements.

use crate::ir::*;
use crate::lift::Lifter;
use crate::rv::RvInsn;
use crate::rvx::{self, XOp};

fn zext32(l: &mut Lifter, r: u8) -> V {
    let a = l.r_get32(r);
    l.emit(Op::Zext, Ty::I64, &[a])
}

/// The function of libm that rounds the way rounding mode `rm` does.
fn rounding(rm: u8, exact: bool) -> &'static str {
    match rm {
        0 => "roundeven",
        1 => "trunc",
        2 => "floor",
        3 => "ceil",
        4 => "round",
        // The mode in the control register; froundnx also reports an inexact result.
        _ if exact => "rint",
        _ => "nearbyint",
    }
}

pub(crate) fn lift_ext(l: &mut Lifter, i: &RvInsn, op: XOp) -> Option<Option<V>> {
    use XOp::*;
    let fty = if i.wide { Ty::F64 } else { Ty::F32 };
    let fsfx = if i.wide { "" } else { "f" };
    match op {
        AddUw | ShAdd | ShAddUw | SlliUw => {
            let a = if op == ShAdd {
                l.r_get(i.rs1)
            } else {
                zext32(l, i.rs1)
            };
            let a = if i.imm != 0 {
                let k = l.c(Ty::I64, i.imm as u64);
                l.bin(Op::Shl, a, k)
            } else {
                a
            };
            let v = if op == SlliUw || i.rs2 == 0 {
                a
            } else {
                let b = l.r_get(i.rs2);
                l.bin(Op::Add, b, a)
            };
            l.r_set(i.rd, v);
        }
        Andn | Orn | Xnor => {
            let a = l.r_get(i.rs1);
            let b = l.r_get(i.rs2);
            let v = match op {
                Andn => {
                    let nb = l.un(Op::Not, b);
                    l.bin(Op::And, a, nb)
                }
                Orn => {
                    let nb = l.un(Op::Not, b);
                    l.bin(Op::Or, a, nb)
                }
                _ => {
                    let x = l.bin(Op::Xor, a, b);
                    l.un(Op::Not, x)
                }
            };
            l.r_set(i.rd, v);
        }
        Clz | Ctz | Cpop => {
            let a = l.r_get(i.rs1);
            let name = match op {
                Clz => "__builtin_clzl",
                Ctz => "__builtin_ctzl",
                _ => "__builtin_popcountl",
            };
            let v = l.intrin(name, Ty::I64, &[a]);
            l.r_set(i.rd, v);
        }
        Clzw | Ctzw | Cpopw => {
            let a = l.r_get32(i.rs1);
            let name = match op {
                Clzw => "__builtin_clz",
                Ctzw => "__builtin_ctz",
                _ => "__builtin_popcount",
            };
            let v = l.intrin(name, Ty::I32, &[a]);
            l.r_set(i.rd, v);
        }
        Max | Maxu | Min | Minu => {
            let a = l.r_get(i.rs1);
            let b = l.r_get(i.rs2);
            let lt = if matches!(op, Max | Min) {
                Op::Slt
            } else {
                Op::Ult
            };
            let c = l.cmp(lt, a, b);
            let v = if matches!(op, Max | Maxu) {
                l.emit(Op::Select, Ty::I64, &[c, b, a])
            } else {
                l.emit(Op::Select, Ty::I64, &[c, a, b])
            };
            l.r_set(i.rd, v);
        }
        SextB | SextH | ZextH => {
            let a = l.r_get(i.rs1);
            let t = l.emit(Op::Trunc, if op == SextB { Ty::I8 } else { Ty::I16 }, &[a]);
            let v = l.emit(if op == ZextH { Op::Zext } else { Op::Sext }, Ty::I64, &[t]);
            l.r_set(i.rd, v);
        }
        Rol | Ror | Rori => {
            let a = l.r_get(i.rs1);
            let b = if op == Rori {
                l.c(Ty::I64, i.imm as u64)
            } else {
                l.r_get(i.rs2)
            };
            let v = l.bin(if op == Rol { Op::Rotl } else { Op::Rotr }, a, b);
            l.r_set(i.rd, v);
        }
        Rolw | Rorw | Roriw => {
            let a = l.r_get32(i.rs1);
            let b = if op == Roriw {
                l.c(Ty::I32, i.imm as u64)
            } else {
                l.r_get32(i.rs2)
            };
            let v = l.bin(if op == Rolw { Op::Rotl } else { Op::Rotr }, a, b);
            l.r_set(i.rd, v);
        }
        OrcB | Rev8 => {
            let a = l.r_get(i.rs1);
            let name = if op == Rev8 {
                "__builtin_bswap64"
            } else {
                "__orc_b"
            };
            let v = l.intrin(name, Ty::I64, &[a]);
            l.r_set(i.rd, v);
        }
        Bclr | Bclri | Bext | Bexti | Binv | Binvi | Bset | Bseti => {
            let a = l.r_get(i.rs1);
            let n = if matches!(op, Bclri | Bexti | Binvi | Bseti) {
                l.c(Ty::I64, i.imm as u64)
            } else {
                l.r_get(i.rs2)
            };
            let one = l.c(Ty::I64, 1);
            let v = match op {
                Bext | Bexti => {
                    let s = l.bin(Op::LShr, a, n);
                    l.bin(Op::And, s, one)
                }
                _ => {
                    let bit = l.bin(Op::Shl, one, n);
                    match op {
                        Bclr | Bclri => {
                            let nb = l.un(Op::Not, bit);
                            l.bin(Op::And, a, nb)
                        }
                        Binv | Binvi => l.bin(Op::Xor, a, bit),
                        _ => l.bin(Op::Or, a, bit),
                    }
                }
            };
            l.r_set(i.rd, v);
        }
        CzeroEqz | CzeroNez => {
            // rd = rs1, or zero when rs2 is (eqz) / is not (nez) zero.
            let a = l.r_get(i.rs1);
            let t = l.r_get(i.rs2);
            let z = l.c(Ty::I64, 0);
            let c = l.cmp(if op == CzeroEqz { Op::Eq } else { Op::Ne }, t, z);
            let z2 = l.c(Ty::I64, 0);
            let v = l.emit(Op::Select, Ty::I64, &[c, z2, a]);
            l.r_set(i.rd, v);
        }
        CboInval | CboClean | CboFlush | CboZero => {
            let a = l.r_get(i.rs1);
            let name = match op {
                CboInval => "__cbo_inval",
                CboClean => "__cbo_clean",
                CboFlush => "__cbo_flush",
                _ => "__cbo_zero",
            };
            l.intrin_se(name, Ty::Void, &[a]);
        }
        PrefetchI | PrefetchR | PrefetchW => {
            let a = l.r_addr(i.rs1, i.imm);
            match op {
                PrefetchR => l.intrin_se("__builtin_prefetch", Ty::Void, &[a]),
                PrefetchW => {
                    let one = l.c(Ty::I32, 1);
                    l.intrin_se("__builtin_prefetch", Ty::Void, &[a, one])
                }
                _ => l.intrin_se("__prefetch_i", Ty::Void, &[a]),
            };
        }
        WrsNto | WrsSto => {
            let name = if op == WrsNto { "__wrs_nto" } else { "__wrs_sto" };
            l.intrin_se(name, Ty::Void, &[]);
        }
        Sret | Mret | Dret | Wfi => {
            let name = match op {
                Sret => "__sret",
                Mret => "__mret",
                Dret => "__dret",
                _ => "__wfi",
            };
            l.intrin_se(name, Ty::Void, &[]);
        }
        SfenceVma => {
            let a = l.r_get(i.rs1);
            let b = l.r_get(i.rs2);
            l.intrin_se("__sfence_vma", Ty::Void, &[a, b]);
        }
        // What a may-be-operation does is up to the machine: zero the destination,
        // or whatever a later extension made of it.
        MopR => {
            let a = l.r_get(i.rs1);
            let v = l.intrin_se(&format!("__mop_r_{}", i.imm), Ty::I64, &[a]);
            l.r_set(i.rd, v);
        }
        MopRr => {
            let a = l.r_get(i.rs1);
            let b = l.r_get(i.rs2);
            let v = l.intrin_se(&format!("__mop_rr_{}", i.imm), Ty::I64, &[a, b]);
            l.r_set(i.rd, v);
        }
        CMop => match i.imm {
            1 | 5 => {
                let r = l.r_get(i.imm as u8);
                let name = if i.imm == 1 { "__sspush" } else { "__sspopchk" };
                l.intrin_se(name, Ty::Void, &[r]);
            }
            n => {
                l.intrin_se(&format!("__c_mop_{n}"), Ty::Void, &[]);
            }
        },
        Sspush => {
            let r = l.r_get(i.rs2);
            l.intrin_se("__sspush", Ty::Void, &[r]);
        }
        Sspopchk => {
            let r = l.r_get(i.rs1);
            l.intrin_se("__sspopchk", Ty::Void, &[r]);
        }
        Ssrdp => {
            let v = l.intrin_se("__ssrdp", Ty::I64, &[]);
            l.r_set(i.rd, v);
        }
        Fli => {
            let x = rvx::fli_value((i.imm & 31) as usize, i.wide);
            let bits = if i.wide {
                x.to_bits()
            } else {
                (x as f32).to_bits() as u64
            };
            let v = l.emit(Op::Const(bits), fty, &[]);
            l.r_fset(i.rd, v);
        }
        Fminm | Fmaxm => {
            // Like fmin / fmax, but a NaN operand gives NaN and -0 is below +0.
            let a = l.r_fget(i.rs1, fty);
            let b = l.r_fget(i.rs2, fty);
            let name = if op == Fminm { "fminimum" } else { "fmaximum" };
            let v = l.intrin(&format!("{name}{fsfx}"), fty, &[a, b]);
            l.r_fset(i.rd, v);
        }
        Fround | Froundnx => {
            let a = l.r_fget(i.rs1, fty);
            let name = format!("{}{fsfx}", rounding(i.rm, op == Froundnx));
            // With the mode taken from the control register the result depends on
            // when it is computed.
            let v = if i.rm == 7 {
                l.intrin_se(&name, fty, &[a])
            } else {
                l.intrin(&name, fty, &[a])
            };
            l.r_fset(i.rd, v);
        }
        FcvtmodWD => {
            let a = l.r_fget(i.rs1, Ty::F64);
            let v = l.intrin("__fcvtmod_w_d", Ty::I32, &[a]);
            l.r_set(i.rd, v);
        }
        Fleq | Fltq => {
            // The quiet forms of fle and flt: the same result.
            let a = l.r_fget(i.rs1, fty);
            let b = l.r_fget(i.rs2, fty);
            let c = l.emit(if op == Fleq { Op::FLe } else { Op::FLt }, Ty::I1, &[a, b]);
            let v = l.r_bool(c);
            l.r_set(i.rd, v);
        }
        // Half precision is only loaded, stored and converted: its values are kept
        // as their sixteen bits.
        Flh => {
            let a = l.r_addr(i.rs1, i.imm);
            let v = l.load(a, Ty::I16);
            l.r_fset(i.rd, v);
        }
        Fsh => {
            let a = l.r_addr(i.rs1, i.imm);
            let v = l.r_fget(i.rs2, Ty::I16);
            l.store(a, v);
        }
        FmvXH => {
            let v = l.r_fget(i.rs1, Ty::I16);
            l.r_set(i.rd, v);
        }
        FmvHX => {
            let a = l.r_get(i.rs1);
            let v = l.emit(Op::Trunc, Ty::I16, &[a]);
            l.r_fset(i.rd, v);
        }
        FcvtFromH => {
            let h = l.r_fget(i.rs1, Ty::I16);
            let name = if i.wide {
                "__half_to_double"
            } else {
                "__half_to_float"
            };
            let v = l.intrin(name, fty, &[h]);
            l.r_fset(i.rd, v);
        }
        FcvtToH => {
            let a = l.r_fget(i.rs1, fty);
            let name = if i.wide {
                "__double_to_half"
            } else {
                "__float_to_half"
            };
            let v = l.intrin(name, Ty::I16, &[a]);
            l.r_fset(i.rd, v);
        }
    }
    Some(None)
}
