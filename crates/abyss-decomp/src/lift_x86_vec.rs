//! x86-64 vector instructions (SSE, AVX, AVX-512) and the mask registers.
//!
//! Scalar floating point becomes arithmetic, whole-register moves become loads, stores
//! and copies, mask registers are integers. Everything else is kept as a pure operation
//! named after the instruction (`vpcmpeqb_256(a, b)`): what it computes is opaque, but
//! which values go in and where the result goes is exact.

use crate::ir::*;
use crate::lift::Lifter;
use crate::lift_x86::{gpr, is_imm};
use iced_x86::{Instruction, Mnemonic, OpAccess, OpKind, Register, RoundingControl};

/// Location and width in bits of a vector register.
pub(crate) fn vreg(r: Register) -> Option<(u32, u32)> {
    let bits = if r.is_xmm() {
        128
    } else if r.is_ymm() {
        256
    } else if r.is_zmm() {
        512
    } else {
        return None;
    };
    let n = r.number() as u32;
    (n < 32).then_some((LOC_FREG + n, bits))
}

pub(crate) fn kreg(r: Register) -> Option<u32> {
    r.is_k().then(|| X86_K0 + r.number() as u32)
}

fn reg(ins: &Instruction, i: u32) -> Register {
    if i < ins.op_count() && ins.op_kind(i) == OpKind::Register {
        ins.op_register(i)
    } else {
        Register::None
    }
}

/// Type of the memory operand: a whole vector, or one element.
fn mem_ty(ins: &Instruction) -> Option<Ty> {
    Some(match ins.memory_size().size() {
        64 => Ty::V512,
        32 => Ty::V256,
        16 => Ty::Vec,
        8 => Ty::I64,
        4 => Ty::I32,
        2 => Ty::I16,
        1 => Ty::I8,
        _ => return None,
    })
}

impl<'a> Lifter<'a> {
    /// Content of a vector register as the operand names it: all of it, or its low
    /// 128 / 256 bits. Where the function uses nothing wider than xmm that is the
    /// register's value as it is.
    pub(crate) fn x_vget(&mut self, r: Register) -> Option<V> {
        let (loc, bits) = vreg(r)?;
        let v = self.get(loc);
        Some(if self.vec_bits > 128 {
            self.emit(Op::VecTo, Ty::vec(bits), &[v])
        } else {
            v
        })
    }

    fn x_kget(&mut self, r: Register, ty: Ty) -> Option<V> {
        let v = self.get(kreg(r)?);
        Some(self.zx(v, ty))
    }

    fn x_kset(&mut self, r: Register, v: V) -> Option<()> {
        let loc = kreg(r)?;
        let z = self.zx(v, Ty::I64);
        self.set(loc, z);
        Some(())
    }
}

pub(crate) fn lift_sse(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    let plain = ins.op_mask() == Register::None
        && !ins.suppress_all_exceptions()
        && ins.rounding_control() == RoundingControl::None;
    if plain && l.attempt(|l| lift_scalar(l, ins)).is_some() {
        return Some(None);
    }
    if reg(ins, 0).is_k() || reg(ins, 1).is_k() {
        if let Some(r) = l.attempt(|l| lift_mask(l, ins)) {
            return Some(r);
        }
    }
    if let Some(r) = l.attempt(|l| lift_vec_flags(l, ins)) {
        return Some(r);
    }
    lift_vec_generic(l, ins)
}

/// `vfmadd213sd` and its relatives: (negate the product, negate the addend, operand
/// order, double).
fn fma_form(m: Mnemonic) -> Option<(bool, bool, u32, bool)> {
    let name = format!("{m:?}");
    let rest = name.strip_prefix("Vf")?;
    let (neg_mul, rest) = match rest.strip_prefix('n') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let (neg_add, rest) = if let Some(r) = rest.strip_prefix("madd") {
        (false, r)
    } else if let Some(r) = rest.strip_prefix("msub") {
        (true, r)
    } else {
        return None;
    };
    let (order, rest) = rest.split_at(rest.len().min(3));
    let order = match order {
        "132" => 132,
        "213" => 213,
        "231" => 231,
        _ => return None,
    };
    let double = match rest {
        "sd" => true,
        "ss" => false,
        _ => return None,
    };
    Some((neg_mul, neg_add, order, double))
}

/// Instructions with a meaning of their own here: scalar floating point, moves of
/// whole registers, and the idioms compilers write with packed logic.
fn lift_scalar(l: &mut Lifter, ins: &Instruction) -> Option<()> {
    use Mnemonic as M;
    let m = ins.mnemonic();
    let n = ins.op_count();
    if n < 2 {
        return None;
    }
    // The VEX forms name the destination apart from the sources.
    let (ia, ib) = (n - 2, n - 1);
    let r0 = reg(ins, 0);
    let r1 = reg(ins, 1);
    match m {
        M::Movss | M::Movsd | M::Vmovss | M::Vmovsd => {
            let fty = if matches!(m, M::Movss | M::Vmovss) {
                Ty::F32
            } else {
                Ty::F64
            };
            if r0.is_xmm() {
                let v = l.x_rd_f(ins, ib, fty)?;
                l.x_wr_x(r0, v)?;
            } else if ins.op0_kind() == OpKind::Memory && r1.is_xmm() {
                let v = l.x_rd_f(ins, 1, fty)?;
                let a = l.x_ea(ins)?;
                l.store(a, v);
            } else {
                return None;
            }
        }
        M::Movaps
        | M::Movups
        | M::Movapd
        | M::Movupd
        | M::Movdqa
        | M::Movdqu
        | M::Lddqu
        | M::Movntdq
        | M::Movntps
        | M::Movntpd
        | M::Movntdqa
        | M::Vmovaps
        | M::Vmovups
        | M::Vmovapd
        | M::Vmovupd
        | M::Vmovdqa
        | M::Vmovdqu
        | M::Vmovdqa32
        | M::Vmovdqa64
        | M::Vmovdqu8
        | M::Vmovdqu16
        | M::Vmovdqu32
        | M::Vmovdqu64
        | M::Vlddqu
        | M::Vmovntdq
        | M::Vmovntps
        | M::Vmovntpd
        | M::Vmovntdqa => {
            if let (Some((d, _)), Some(_)) = (vreg(r0), vreg(r1)) {
                // A copy of less than the whole register carries only that much.
                let v = l.x_vget(r1)?;
                l.set(d, v);
            } else if let (Some((d, db)), OpKind::Memory) = (vreg(r0), ins.op1_kind()) {
                let a = l.x_ea(ins)?;
                let v = l.load(a, Ty::vec(db));
                l.set(d, v);
            } else if ins.op0_kind() == OpKind::Memory && vreg(r1).is_some() {
                let v = l.x_vget(r1)?;
                let a = l.x_ea(ins)?;
                l.store(a, v);
            } else {
                return None;
            }
        }
        M::Movq | M::Movd | M::Vmovq | M::Vmovd => {
            let ity = if matches!(m, M::Movq | M::Vmovq) {
                Ty::I64
            } else {
                Ty::I32
            };
            if r0.is_xmm() {
                let v = if r1.is_xmm() {
                    let s = l.get(vreg(r1)?.0);
                    l.emit(Op::VecTo, ity, &[s])
                } else if r1 != Register::None {
                    let (_, bits, _) = gpr(r1)?;
                    if bits != ity.bits() {
                        return None;
                    }
                    l.x_rd_reg(r1)?
                } else if ins.op1_kind() == OpKind::Memory {
                    let a = l.x_ea(ins)?;
                    l.load(a, ity)
                } else {
                    return None;
                };
                l.x_wr_x(r0, v)?;
            } else if r1.is_xmm() {
                let s = l.get(vreg(r1)?.0);
                let v = l.emit(Op::VecTo, ity, &[s]);
                if r0 != Register::None {
                    let (_, bits, _) = gpr(r0)?;
                    if bits != ity.bits() {
                        return None;
                    }
                    l.x_wr_reg(r0, v)?;
                } else if ins.op0_kind() == OpKind::Memory {
                    let a = l.x_ea(ins)?;
                    l.store(a, v);
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        M::Addss
        | M::Subss
        | M::Mulss
        | M::Divss
        | M::Addsd
        | M::Subsd
        | M::Mulsd
        | M::Divsd
        | M::Vaddss
        | M::Vsubss
        | M::Vmulss
        | M::Vdivss
        | M::Vaddsd
        | M::Vsubsd
        | M::Vmulsd
        | M::Vdivsd => {
            let fty = if matches!(
                m,
                M::Addss
                    | M::Subss
                    | M::Mulss
                    | M::Divss
                    | M::Vaddss
                    | M::Vsubss
                    | M::Vmulss
                    | M::Vdivss
            ) {
                Ty::F32
            } else {
                Ty::F64
            };
            let a = l.x_rd_f(ins, ia, fty)?;
            let b = l.x_rd_f(ins, ib, fty)?;
            let op = match m {
                M::Addss | M::Addsd | M::Vaddss | M::Vaddsd => Op::FAdd,
                M::Subss | M::Subsd | M::Vsubss | M::Vsubsd => Op::FSub,
                M::Mulss | M::Mulsd | M::Vmulss | M::Vmulsd => Op::FMul,
                _ => Op::FDiv,
            };
            let r = l.emit(op, fty, &[a, b]);
            l.x_wr_x(r0, r)?;
        }
        M::Sqrtss | M::Sqrtsd | M::Vsqrtss | M::Vsqrtsd => {
            let fty = if matches!(m, M::Sqrtss | M::Vsqrtss) {
                Ty::F32
            } else {
                Ty::F64
            };
            let b = l.x_rd_f(ins, ib, fty)?;
            let r = l.emit(Op::FSqrt, fty, &[b]);
            l.x_wr_x(r0, r)?;
        }
        M::Minss
        | M::Minsd
        | M::Maxss
        | M::Maxsd
        | M::Vminss
        | M::Vminsd
        | M::Vmaxss
        | M::Vmaxsd => {
            let fty = if matches!(m, M::Minss | M::Maxss | M::Vminss | M::Vmaxss) {
                Ty::F32
            } else {
                Ty::F64
            };
            let a = l.x_rd_f(ins, ia, fty)?;
            let b = l.x_rd_f(ins, ib, fty)?;
            let c = if matches!(m, M::Minss | M::Minsd | M::Vminss | M::Vminsd) {
                l.emit(Op::FLt, Ty::I1, &[a, b])
            } else {
                l.emit(Op::FLt, Ty::I1, &[b, a])
            };
            let r = l.emit(Op::Select, fty, &[c, a, b]);
            l.x_wr_x(r0, r)?;
        }
        M::Ucomiss
        | M::Ucomisd
        | M::Comiss
        | M::Comisd
        | M::Vucomiss
        | M::Vucomisd
        | M::Vcomiss
        | M::Vcomisd => {
            let fty = if matches!(m, M::Ucomiss | M::Comiss | M::Vucomiss | M::Vcomiss) {
                Ty::F32
            } else {
                Ty::F64
            };
            let a = l.x_rd_f(ins, 0, fty)?;
            let b = l.x_rd_f(ins, 1, fty)?;
            l.x_flags(FlagKind::FCmp, a, b);
        }
        M::Cvtsi2sd | M::Cvtsi2ss | M::Vcvtsi2sd | M::Vcvtsi2ss => {
            let fty = if matches!(m, M::Cvtsi2ss | M::Vcvtsi2ss) {
                Ty::F32
            } else {
                Ty::F64
            };
            let ity = l.x_op_ty(ins, ib)?;
            if ity != Ty::I32 && ity != Ty::I64 {
                return None;
            }
            let v = l.x_rd(ins, ib, ity)?;
            let r = l.emit(Op::SToF, fty, &[v]);
            l.x_wr_x(r0, r)?;
        }
        M::Cvttsd2si
        | M::Cvttss2si
        | M::Cvtsd2si
        | M::Cvtss2si
        | M::Vcvttsd2si
        | M::Vcvttss2si
        | M::Vcvtsd2si
        | M::Vcvtss2si => {
            let fty = if matches!(
                m,
                M::Cvttss2si | M::Cvtss2si | M::Vcvttss2si | M::Vcvtss2si
            ) {
                Ty::F32
            } else {
                Ty::F64
            };
            let ity = l.x_op_ty(ins, 0)?;
            let b = l.x_rd_f(ins, 1, fty)?;
            let r = if matches!(
                m,
                M::Cvttsd2si | M::Cvttss2si | M::Vcvttsd2si | M::Vcvttss2si
            ) {
                l.emit(Op::FToS, ity, &[b])
            } else {
                // Rounds the way MXCSR says: keeps its place among changes to it.
                l.intrin_se(if ity == Ty::I64 { "llrint" } else { "lrint" }, ity, &[b])
            };
            l.x_wr_reg(r0, r)?;
        }
        M::Cvtss2sd | M::Cvtsd2ss | M::Vcvtss2sd | M::Vcvtsd2ss => {
            let (from, to) = if matches!(m, M::Cvtss2sd | M::Vcvtss2sd) {
                (Ty::F32, Ty::F64)
            } else {
                (Ty::F64, Ty::F32)
            };
            let b = l.x_rd_f(ins, ib, from)?;
            let r = l.emit(Op::FConv, to, &[b]);
            l.x_wr_x(r0, r)?;
        }
        M::Xorps
        | M::Xorpd
        | M::Pxor
        | M::Andps
        | M::Andpd
        | M::Pand
        | M::Vxorps
        | M::Vxorpd
        | M::Vpxor
        | M::Vpxord
        | M::Vpxorq
        | M::Vandps
        | M::Vandpd
        | M::Vpand => {
            let is_xor = matches!(
                m,
                M::Xorps | M::Xorpd | M::Pxor | M::Vxorps | M::Vxorpd | M::Vpxor | M::Vpxord | M::Vpxorq
            );
            let (dloc, dbits) = vreg(r0)?;
            let (ra, rb) = (reg(ins, ia), reg(ins, ib));
            if is_xor && ra != Register::None && ra == rb {
                // A register xor-ed with itself: zero (the VEX forms clear the rest
                // of the register as well).
                let z = l.emit(Op::Const(0), Ty::vec(dbits.max(l.vec_bits)), &[]);
                l.set(dloc, z);
                return Some(());
            }
            // The sign bit flipped or cleared through a constant: -x and fabs(x).
            if !r0.is_xmm() || ins.op_kind(ib) != OpKind::Memory {
                return None;
            }
            let k = l.x_const_mem(ins)?;
            let lo64 = u64::from_le_bytes(k[..8].try_into().ok()?);
            let lo32 = u32::from_le_bytes(k[..4].try_into().ok()?);
            let (fty, op) = if is_xor {
                if lo64 == 0x8000_0000_0000_0000 {
                    (Ty::F64, Op::FNeg)
                } else if lo32 == 0x8000_0000 {
                    (Ty::F32, Op::FNeg)
                } else {
                    return None;
                }
            } else if lo64 == 0x7fff_ffff_ffff_ffff {
                (Ty::F64, Op::FAbs)
            } else if lo32 == 0x7fff_ffff {
                (Ty::F32, Op::FAbs)
            } else {
                return None;
            };
            let a = l.x_rd_f(ins, ia, fty)?;
            let r = l.emit(op, fty, &[a]);
            l.x_wr_x(r0, r)?;
        }
        _ => {
            let (neg_mul, neg_add, order, double) = fma_form(m)?;
            if n != 3 {
                return None;
            }
            let fty = if double { Ty::F64 } else { Ty::F32 };
            let x0 = l.x_rd_f(ins, 0, fty)?;
            let x1 = l.x_rd_f(ins, 1, fty)?;
            let x2 = l.x_rd_f(ins, 2, fty)?;
            // The digits say which operand is the first factor, the second factor
            // and the addend.
            let (mut a, b, mut c) = match order {
                132 => (x0, x2, x1),
                213 => (x1, x0, x2),
                _ => (x1, x2, x0),
            };
            if neg_mul {
                a = l.emit(Op::FNeg, fty, &[a]);
            }
            if neg_add {
                c = l.emit(Op::FNeg, fty, &[c]);
            }
            let r = l.intrin(if double { "fma" } else { "fmaf" }, fty, &[a, b, c]);
            l.x_wr_x(r0, r)?;
        }
    }
    Some(())
}

/// Instructions on the mask registers k0..k7: integers of 8 to 64 bits.
fn lift_mask(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    let name = format!("{:?}", ins.mnemonic()).to_lowercase();
    if !name.starts_with('k') || ins.op_count() < 2 {
        return None;
    }
    let (stem, w) = match name.strip_prefix("kunpck") {
        Some(rest) => (
            "kunpck",
            match rest {
                "bw" => 8,
                "wd" => 16,
                "dq" => 32,
                _ => return None,
            },
        ),
        None => {
            let (stem, sfx) = name.split_at(name.len() - 1);
            (
                stem,
                match sfx {
                    "b" => 8,
                    "w" => 16,
                    "d" => 32,
                    "q" => 64,
                    _ => return None,
                },
            )
        }
    };
    let ty = Ty::int(w);
    let (r0, r1, r2) = (reg(ins, 0), reg(ins, 1), reg(ins, 2));
    match stem {
        "kmov" => {
            let v = match ins.op1_kind() {
                OpKind::Register if r1.is_k() => l.x_kget(r1, ty)?,
                OpKind::Register => {
                    let x = l.x_rd_reg(r1)?;
                    l.zx(x, ty)
                }
                OpKind::Memory => {
                    let a = l.x_ea(ins)?;
                    l.load(a, ty)
                }
                _ => return None,
            };
            match ins.op0_kind() {
                OpKind::Register if r0.is_k() => l.x_kset(r0, v)?,
                OpKind::Register => {
                    let (_, bits, _) = gpr(r0)?;
                    let z = l.zx(v, Ty::int(bits));
                    l.x_wr_reg(r0, z)?;
                }
                OpKind::Memory => {
                    let a = l.x_ea(ins)?;
                    l.store(a, v);
                }
                _ => return None,
            }
        }
        "kortest" | "ktest" => {
            let a = l.x_kget(r0, ty)?;
            let b = l.x_kget(r1, ty)?;
            let zero = l.c(ty, 0);
            let (zf, cf) = if stem == "kortest" {
                // ZF: no bit set. CF: every bit set.
                let o = if r0 == r1 { a } else { l.bin(Op::Or, a, b) };
                let ones = l.c(ty, u64::MAX);
                (l.cmp(Op::Eq, o, zero), l.cmp(Op::Eq, o, ones))
            } else {
                let both = l.bin(Op::And, a, b);
                let na = l.un(Op::Not, a);
                let only_b = l.bin(Op::And, na, b);
                let zero2 = l.c(ty, 0);
                (l.cmp(Op::Eq, both, zero), l.cmp(Op::Eq, only_b, zero2))
            };
            l.x_flags(FlagKind::ZfCf, zf, cf);
        }
        "knot" => {
            let a = l.x_kget(r1, ty)?;
            let r = l.un(Op::Not, a);
            l.x_kset(r0, r)?;
        }
        "kand" | "kor" | "kxor" | "kxnor" | "kandn" | "kadd" => {
            let a = l.x_kget(r1, ty)?;
            let b = l.x_kget(r2, ty)?;
            let r = match stem {
                "kand" => l.bin(Op::And, a, b),
                "kor" => l.bin(Op::Or, a, b),
                "kxor" => l.bin(Op::Xor, a, b),
                "kadd" => l.bin(Op::Add, a, b),
                "kandn" => {
                    let na = l.un(Op::Not, a);
                    l.bin(Op::And, na, b)
                }
                _ => {
                    let x = l.bin(Op::Xor, a, b);
                    l.un(Op::Not, x)
                }
            };
            l.x_kset(r0, r)?;
        }
        "kshiftl" | "kshiftr" => {
            let a = l.x_kget(r1, ty)?;
            let by = ins.immediate(2) & 0xff;
            let r = if by >= w as u64 {
                l.c(ty, 0)
            } else {
                let c = l.c(ty, by);
                l.bin(if stem == "kshiftl" { Op::Shl } else { Op::LShr }, a, c)
            };
            l.x_kset(r0, r)?;
        }
        "kunpck" => {
            let wide = Ty::int(2 * w);
            let hi = l.x_kget(r1, ty)?;
            let lo = l.x_kget(r2, ty)?;
            let (hi, lo) = (l.zx(hi, wide), l.zx(lo, wide));
            let c = l.c(wide, w as u64);
            let sh = l.bin(Op::Shl, hi, c);
            let r = l.bin(Op::Or, sh, lo);
            l.x_kset(r0, r)?;
        }
        _ => return None,
    }
    Some(None)
}

/// What the operands of a vector instruction are, once every register it uses has
/// been found among them.
struct Shape {
    /// Mnemonic with the vector width: `vpaddb_256`.
    name: String,
    /// How the instruction uses its first operand.
    op0: OpAccess,
    /// Values of the source operands in operand order; the first operand is among
    /// them when the instruction reads it.
    args: Vec<V>,
    /// Value of the mask register of a masked instruction.
    mask: Option<V>,
}

/// Read the operands of a vector instruction. `implicit`: locations the instruction
/// uses without naming them, which the caller takes care of.
fn vec_shape(l: &mut Lifter, ins: &Instruction, implicit: &[u32]) -> Option<Shape> {
    if ins.suppress_all_exceptions() || ins.rounding_control() != RoundingControl::None {
        return None;
    }
    let n = ins.op_count();
    if n == 0 || n > 5 {
        return None;
    }
    let mut explicit: Vec<u32> = implicit.to_vec();
    let mut bits = 0;
    let mut vector = false;
    for i in 0..n {
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                if let Some((loc, b)) = vreg(r) {
                    vector = true;
                    bits = bits.max(b);
                    explicit.push(loc);
                } else if let Some(loc) = kreg(r) {
                    vector = true;
                    explicit.push(loc);
                } else if let Some((loc, _, hi)) = gpr(r) {
                    if hi {
                        return None;
                    }
                    explicit.push(loc);
                } else {
                    return None;
                }
            }
            OpKind::Memory => {
                for r in [ins.memory_base(), ins.memory_index()] {
                    if r == Register::None || r == Register::RIP {
                        continue;
                    }
                    // A vector register as index (gather, scatter) is not modelled.
                    let (loc, b, _) = gpr(r)?;
                    if b != 64 {
                        return None;
                    }
                    explicit.push(loc);
                }
                if !ins.is_broadcast() {
                    if let Some(t) = mem_ty(ins) {
                        if t.is_vec() {
                            bits = bits.max(t.bits());
                        }
                    }
                }
            }
            k if is_imm(k) => {}
            _ => return None,
        }
    }
    if !vector {
        return None;
    }
    let mask_reg = ins.op_mask();
    if let Some(loc) = kreg(mask_reg) {
        explicit.push(loc);
    }
    let op0;
    {
        let info = l.x86info.info(ins);
        for ur in info.used_registers() {
            let r = ur.register();
            let loc = if r.is_gpr() {
                let n = r.full_register().number() as u32;
                if n >= 16 {
                    return None;
                }
                n
            } else if let Some((loc, _)) = vreg(r) {
                loc
            } else if let Some(loc) = kreg(r) {
                loc
            } else if r == Register::RIP || r.is_segment_register() {
                continue;
            } else {
                return None;
            };
            if !explicit.contains(&loc) {
                return None;
            }
        }
        op0 = info.op0_access();
    }
    let op0_read = matches!(
        op0,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    );
    let mut args: Vec<V> = Vec::new();
    for i in 0..n {
        if i == 0 && !op0_read {
            continue;
        }
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                if vreg(r).is_some() {
                    args.push(l.x_vget(r)?);
                } else if let Some(loc) = kreg(r) {
                    args.push(l.get(loc));
                } else {
                    args.push(l.x_rd_reg(r)?);
                }
            }
            OpKind::Memory => {
                let ty = mem_ty(ins)?;
                let a = l.x_ea(ins)?;
                let v = l.load(a, ty);
                args.push(if ins.is_broadcast() {
                    // One element, repeated to fill the vector.
                    l.intrin("__broadcast", Ty::vec(bits), &[v])
                } else {
                    v
                });
            }
            _ => args.push(l.c(Ty::I32, ins.immediate(i) & 0xff)),
        }
    }
    let mask = match kreg(mask_reg) {
        Some(loc) => Some(l.get(loc)),
        None => None,
    };
    let mut name = format!("{:?}", ins.mnemonic()).to_lowercase();
    match bits {
        256 => name.push_str("_256"),
        512 => name.push_str("_512"),
        _ => {}
    }
    Some(Shape {
        name,
        op0,
        args,
        mask,
    })
}

/// Vector instructions whose result is in the flags: both flags that matter become
/// named conditions (`ptest_zf(a, b)`).
fn lift_vec_flags(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    use Mnemonic as M;
    let m = ins.mnemonic();
    let (implicit, kind): (&[u32], FlagKind) = match m {
        // SF = OF = 0
        M::Ptest | M::Vptest | M::Vtestps | M::Vtestpd => (&[], FlagKind::ZfCf),
        // Explicit-length forms take the lengths in eax and edx.
        M::Pcmpistri | M::Vpcmpistri => (&[1], FlagKind::ZfCfOnly),
        M::Pcmpistrm | M::Vpcmpistrm => (&[LOC_FREG], FlagKind::ZfCfOnly),
        M::Pcmpestri | M::Vpcmpestri => (&[0, 1, 2], FlagKind::ZfCfOnly),
        M::Pcmpestrm | M::Vpcmpestrm => (&[0, 2, LOC_FREG], FlagKind::ZfCfOnly),
        _ => return None,
    };
    let sh = vec_shape(l, ins, implicit)?;
    if sh.mask.is_some() || ins.op_count() < 2 {
        return None;
    }
    let mut args = sh.args;
    if matches!(m, M::Pcmpestri | M::Vpcmpestri | M::Pcmpestrm | M::Vpcmpestrm) {
        // (a, length of a, b, length of b, mode)
        if args.len() != 3 {
            return None;
        }
        let la = l.x_rd_reg(Register::EAX)?;
        let lb = l.x_rd_reg(Register::EDX)?;
        args = vec![args[0], la, args[1], lb, args[2]];
    }
    match m {
        M::Pcmpistri | M::Vpcmpistri | M::Pcmpestri | M::Vpcmpestri => {
            let v = l.intrin(&sh.name, Ty::I32, &args);
            l.x_wr_reg(Register::ECX, v)?;
        }
        M::Pcmpistrm | M::Vpcmpistrm | M::Pcmpestrm | M::Vpcmpestrm => {
            let v = l.intrin(&sh.name, Ty::Vec, &args);
            l.set(LOC_FREG, v);
        }
        _ => {}
    }
    let zf = l.intrin(&format!("{}_zf", sh.name), Ty::I1, &args);
    let cf = l.intrin(&format!("{}_cf", sh.name), Ty::I1, &args);
    l.x_flags(kind, zf, cf);
    Some(None)
}

/// Packed / vector instructions without a meaning of their own here are kept as pure,
/// named operations on whole register values (`pshufd(x, 0xe8)`, `vpaddb_256(a, b)`).
/// Only instructions whose every register use is an explicit operand and that leave
/// the flags alone qualify.
///
/// A masked instruction gets `_mask` or `_maskz` after its name and the mask as an
/// argument, the way the Intel intrinsics do it: `op_mask(old, k, a, b)` keeps the
/// elements of `old` where `k` is clear, `op_maskz(k, a, b)` clears them.
fn lift_vec_generic(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    if ins.rflags_modified() != 0 || ins.rflags_read() != 0 {
        return None;
    }
    let sh = vec_shape(l, ins, &[])?;
    let mut name = sh.name;
    let mut args = sh.args;
    let r0 = reg(ins, 0);
    if ins.op0_kind() == OpKind::Memory {
        // A result that goes to memory.
        let ty = mem_ty(ins)?;
        let a = l.x_ea(ins)?;
        match (sh.op0, sh.mask) {
            (OpAccess::Write, None) => {
                let v = l.intrin(&name, ty, &args);
                l.store(a, v);
            }
            (OpAccess::CondWrite, Some(k)) => {
                // Only the elements the mask selects are written.
                name.push_str("_mask_store");
                let mut all = vec![a, k];
                all.append(&mut args);
                l.intrin_se(&name, Ty::Void, &all);
            }
            _ => return None,
        }
        return Some(None);
    }
    if let Some(k) = sh.mask {
        let keeps = matches!(sh.op0, OpAccess::ReadWrite | OpAccess::ReadCondWrite);
        if keeps && !ins.zeroing_masking() && !r0.is_k() {
            // The first argument is the destination as it was.
            name.push_str("_mask");
            args.insert(1, k);
        } else {
            // Also a comparison into a mask register: bits the mask does not
            // select are clear.
            name.push_str("_maskz");
            args.insert(0, k);
        }
    }
    if let Some((loc, bits)) = vreg(r0) {
        let v = l.intrin(&name, Ty::vec(bits), &args);
        l.set(loc, v);
    } else if r0.is_k() {
        let v = l.intrin(&name, Ty::I64, &args);
        l.x_kset(r0, v)?;
    } else {
        let (_, bits, _) = gpr(r0)?;
        if bits != 32 && bits != 64 {
            return None;
        }
        let v = l.intrin(&name, Ty::int(bits), &args);
        l.x_wr_reg(r0, v)?;
    }
    Some(None)
}
