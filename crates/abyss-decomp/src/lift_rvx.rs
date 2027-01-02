//! Semantics of the scalar RVA23 extensions decoded in `rvx.rs`. Bit manipulation,
//! conditional zeroing and half precision are ordinary expressions; the hints, the
//! cache-block operations, the atomics and what only a kernel or hypervisor executes
//! are named operations.

use crate::ir::*;
use crate::lift::Lifter;
use crate::lift_rv::{fp_ty, libm_suffix, static_rm, ty_word};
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
    let fty = fp_ty(i);
    let fsfx = libm_suffix(fty);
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
        SfenceVma | SinvalVma | HinvalVvma | HinvalGvma | HfenceVvma | HfenceGvma => {
            let a = l.r_get(i.rs1);
            let b = l.r_get(i.rs2);
            let name = format!("__{}", rvx::mnemonic(i, op).replace('.', "_"));
            l.intrin_se(&name, Ty::Void, &[a, b]);
        }
        SfenceWInval | SfenceInvalIr => {
            let name = format!("__{}", rvx::mnemonic(i, op).replace('.', "_"));
            l.intrin_se(&name, Ty::Void, &[]);
        }
        // Guest memory as the hypervisor reads and writes it: which translation
        // applies is in the name.
        Hlv => {
            let name = rvx::HLV_NAMES[(i.imm as usize).min(rvx::HLV_NAMES.len() - 1)];
            let (ty, unsigned) = match name {
                "hlv.b" => (Ty::I8, false),
                "hlv.bu" => (Ty::I8, true),
                "hlv.h" => (Ty::I16, false),
                "hlv.hu" | "hlvx.hu" => (Ty::I16, true),
                "hlv.w" => (Ty::I32, false),
                "hlv.wu" | "hlvx.wu" => (Ty::I32, true),
                _ => (Ty::I64, false),
            };
            let a = l.r_get(i.rs1);
            let v = l.intrin_se(&format!("__{}", name.replace('.', "_")), ty, &[a]);
            let v = if unsigned {
                l.zx(v, Ty::I64)
            } else {
                l.sx(v, Ty::I64)
            };
            l.r_set(i.rd, v);
        }
        Hsv => {
            let ty = [Ty::I8, Ty::I16, Ty::I32, Ty::I64][(i.imm & 3) as usize];
            let a = l.r_get(i.rs1);
            let v = l.r_get(i.rs2);
            let v = l.zx(v, ty);
            let name = format!("__{}", rvx::mnemonic(i, op).replace('.', "_"));
            l.intrin_se(&name, Ty::Void, &[a, v]);
        }
        Clmul | Clmulh | Clmulr => {
            let a = l.r_get(i.rs1);
            let b = l.r_get(i.rs2);
            let name = match op {
                Clmul => "__clmul",
                Clmulh => "__clmulh",
                _ => "__clmulr",
            };
            let v = l.intrin(name, Ty::I64, &[a, b]);
            l.r_set(i.rd, v);
        }
        // The atomics: named after the instruction, the address first. The ordering
        // bits (aq, rl) are not shown.
        AmoSmall | Ssamoswap => {
            let (ty, sfx) = match (op, i.wide) {
                (AmoSmall, false) => (Ty::I8, "b"),
                (AmoSmall, true) => (Ty::I16, "h"),
                (_, false) => (Ty::I32, "w"),
                _ => (Ty::I64, "d"),
            };
            let base = if op == AmoSmall {
                rvx::amo_name(i.imm)?
            } else {
                "ssamoswap"
            };
            let a = l.r_get(i.rs1);
            let s = l.r_get(i.rs2);
            let s = l.zx(s, ty);
            let v = l.intrin_se(&format!("__{base}_{sfx}"), ty, &[a, s]);
            l.r_set(i.rd, v);
        }
        // Compare and swap: the destination holds what is expected and receives
        // what was there.
        Amocas if i.imm < 4 => {
            let k = (i.imm & 3) as usize;
            let ty = [Ty::I8, Ty::I16, Ty::I32, Ty::I64][k];
            let a = l.r_get(i.rs1);
            let e = l.r_get(i.rd);
            let e = l.zx(e, ty);
            let n = l.r_get(i.rs2);
            let n = l.zx(n, ty);
            let v = l.intrin_se(&format!("__amocas_{}", ["b", "h", "w", "d"][k]), ty, &[a, e, n]);
            l.r_set(i.rd, v);
        }
        Amocas => {
            // Sixteen bytes: each operand is a pair of registers, the low half in
            // the first; the pair that starts at zero is zero.
            let pair = |l: &mut Lifter, r: u8| -> (V, V) {
                if r == 0 {
                    (l.c(Ty::I64, 0), l.c(Ty::I64, 0))
                } else {
                    (l.r_get(r), l.r_get((r + 1) & 31))
                }
            };
            let a = l.r_get(i.rs1);
            let (elo, ehi) = pair(l, i.rd);
            let (nlo, nhi) = pair(l, i.rs2);
            let lo = l.intrin_se("__amocas_q", Ty::I64, &[a, elo, ehi, nlo, nhi]);
            let hi = l.intrin("__amocas_q_high", Ty::I64, &[lo]);
            if i.rd != 0 {
                l.r_set(i.rd, lo);
                l.r_set((i.rd + 1) & 31, hi);
            }
        }
        // The other sixteen-bit float format (`__bf16`), which is only loaded,
        // stored and converted to and from single precision.
        FcvtBf16S => {
            let a = l.r_fget(i.rs1, Ty::F32);
            let v = match static_rm(i.rm) {
                Some(rm) => l.intrin(&format!("__to_bf16_{rm}"), Ty::BF16, &[a]),
                None => l.emit(Op::FConv, Ty::BF16, &[a]),
            };
            l.r_fset(i.rd, v);
        }
        FcvtSBf16 => {
            // Widening is exact.
            let h = l.r_fget(i.rs1, Ty::BF16);
            let v = l.emit(Op::FConv, Ty::F32, &[h]);
            l.r_fset(i.rd, v);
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
            let index = (i.imm & 31) as usize;
            let x = rvx::fli_value(index, i.wide);
            let bits = match fty {
                // The smallest normal half; what is too large for a half is infinite.
                Ty::F16 if index == 1 => 0x0400,
                Ty::F16 => crate::half::from_f64(x) as u64,
                Ty::F64 => x.to_bits(),
                _ => (x as f32).to_bits() as u64,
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
        // Half precision: a float type like the others (`_Float16`). With Zfhmin
        // alone it is only loaded, stored and converted.
        Flh => {
            let a = l.r_addr(i.rs1, i.imm);
            let v = l.load(a, Ty::F16);
            l.r_fset(i.rd, v);
        }
        Fsh => {
            let a = l.r_addr(i.rs1, i.imm);
            let v = l.r_fget(i.rs2, Ty::F16);
            l.store(a, v);
        }
        FmvXH => {
            let v = l.r_fget(i.rs1, Ty::I16);
            l.r_set(i.rd, v);
        }
        FmvHX => {
            let a = l.r_get(i.rs1);
            let t = l.emit(Op::Trunc, Ty::I16, &[a]);
            let v = l.emit(Op::Bitcast, Ty::F16, &[t]);
            l.r_fset(i.rd, v);
        }
        FcvtFromH => {
            // Widening is exact.
            let h = l.r_fget(i.rs1, Ty::F16);
            let v = l.emit(Op::FConv, fty, &[h]);
            l.r_fset(i.rd, v);
        }
        FcvtToH => {
            let a = l.r_fget(i.rs1, fty);
            let v = match static_rm(i.rm) {
                Some(rm) => l.intrin(&format!("__to_{}_{rm}", ty_word(Ty::F16)), Ty::F16, &[a]),
                None => l.emit(Op::FConv, Ty::F16, &[a]),
            };
            l.r_fset(i.rd, v);
        }
    }
    Some(None)
}
