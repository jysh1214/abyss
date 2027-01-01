//! x86-64 semantics. Anything not covered here returns `None` and is emitted by the
//! driver as an `Asm` instruction with explicit register inputs and outputs.

use crate::dis::Dec;
use crate::ir::*;
use crate::lift::Lifter;
use crate::InsnKind;
use iced_x86::{ConditionCode, Instruction, Mnemonic, OpAccess, OpKind, Register};

fn gpr(r: Register) -> Option<(u32, u32, bool)> {
    if !r.is_gpr() {
        return None;
    }
    let n = r.full_register().number() as u32;
    if n >= 16 {
        return None;
    }
    let hi = matches!(r, Register::AH | Register::CH | Register::DH | Register::BH);
    Some((n, (r.size() * 8) as u32, hi))
}

fn xmm(r: Register) -> Option<u32> {
    if r.is_xmm() && r.number() < 32 {
        Some(LOC_FREG + r.number() as u32)
    } else {
        None
    }
}

fn cc_of(c: ConditionCode) -> Option<Cc> {
    Some(match c {
        ConditionCode::o => Cc::O,
        ConditionCode::no => Cc::No,
        ConditionCode::b => Cc::B,
        ConditionCode::ae => Cc::Ae,
        ConditionCode::e => Cc::E,
        ConditionCode::ne => Cc::Ne,
        ConditionCode::be => Cc::Be,
        ConditionCode::a => Cc::A,
        ConditionCode::s => Cc::S,
        ConditionCode::ns => Cc::Ns,
        ConditionCode::p => Cc::P,
        ConditionCode::np => Cc::Np,
        ConditionCode::l => Cc::L,
        ConditionCode::ge => Cc::Ge,
        ConditionCode::le => Cc::Le,
        ConditionCode::g => Cc::G,
        ConditionCode::None => return None,
    })
}

fn is_setcc(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        m,
        M::Seta
            | M::Setae
            | M::Setb
            | M::Setbe
            | M::Sete
            | M::Setg
            | M::Setge
            | M::Setl
            | M::Setle
            | M::Setne
            | M::Setno
            | M::Setnp
            | M::Setns
            | M::Seto
            | M::Setp
            | M::Sets
    )
}

fn is_cmovcc(m: Mnemonic) -> bool {
    use Mnemonic as M;
    matches!(
        m,
        M::Cmova
            | M::Cmovae
            | M::Cmovb
            | M::Cmovbe
            | M::Cmove
            | M::Cmovg
            | M::Cmovge
            | M::Cmovl
            | M::Cmovle
            | M::Cmovne
            | M::Cmovno
            | M::Cmovnp
            | M::Cmovns
            | M::Cmovo
            | M::Cmovp
            | M::Cmovs
    )
}

fn is_imm(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

impl<'a> Lifter<'a> {
    fn x_ea(&mut self, ins: &Instruction) -> Option<V> {
        if ins.is_ip_rel_memory_operand() {
            return Some(self.emit(Op::Addr(ins.ip_rel_memory_address()), Ty::I64, &[]));
        }
        let base = ins.memory_base();
        let index = ins.memory_index();
        let scale = ins.memory_index_scale() as u64;
        let disp = ins.memory_displacement64();
        let seg = ins.segment_prefix();
        let mut acc: Option<V> = None;
        if base != Register::None {
            let (l, bits, _) = gpr(base)?;
            if bits != 64 {
                return None;
            }
            acc = Some(self.get(l));
        }
        if index != Register::None {
            let (l, bits, _) = gpr(index)?;
            if bits != 64 {
                return None;
            }
            let mut iv = self.get(l);
            if scale != 1 {
                let s = self.c(Ty::I64, scale);
                iv = self.bin(Op::Mul, iv, s);
            }
            acc = Some(match acc {
                Some(a) => self.bin(Op::Add, a, iv),
                None => iv,
            });
        }
        let segmented = matches!(seg, Register::FS | Register::GS);
        let mut v = match acc {
            Some(a) => {
                if disp != 0 {
                    let d = if base == Register::None
                        && !segmented
                        && disp >= 0x10000
                        && (disp as i64) > 0
                    {
                        self.emit(Op::Addr(disp), Ty::I64, &[])
                    } else {
                        self.c(Ty::I64, disp)
                    };
                    self.bin(Op::Add, a, d)
                } else {
                    a
                }
            }
            None => {
                if segmented {
                    self.c(Ty::I64, disp)
                } else {
                    self.emit(Op::Addr(disp), Ty::I64, &[])
                }
            }
        };
        if segmented {
            let sb = self.get(if seg == Register::FS { X86_FS } else { X86_GS });
            v = self.bin(Op::Add, sb, v);
        }
        Some(v)
    }

    fn x_op_ty(&self, ins: &Instruction, i: u32) -> Option<Ty> {
        match ins.op_kind(i) {
            OpKind::Register => gpr(ins.op_register(i)).map(|(_, b, _)| Ty::int(b)),
            OpKind::Memory => match ins.memory_size().size() {
                1 => Some(Ty::I8),
                2 => Some(Ty::I16),
                4 => Some(Ty::I32),
                8 => Some(Ty::I64),
                _ => None,
            },
            _ => None,
        }
    }

    fn x_rd_reg(&mut self, r: Register) -> Option<V> {
        let (loc, bits, hi) = gpr(r)?;
        let mut v = self.get(loc);
        if hi {
            let c = self.c(Ty::I64, 8);
            v = self.bin(Op::LShr, v, c);
        }
        Some(self.zx(v, Ty::int(bits)))
    }

    fn x_rd(&mut self, ins: &Instruction, i: u32, ty: Ty) -> Option<V> {
        let k = ins.op_kind(i);
        match k {
            OpKind::Register => {
                let v = self.x_rd_reg(ins.op_register(i))?;
                if self.f.ty(v) != ty {
                    return None;
                }
                Some(v)
            }
            OpKind::Memory => {
                let a = self.x_ea(ins)?;
                Some(self.load(a, ty))
            }
            _ if is_imm(k) => Some(self.c(ty, ins.immediate(i))),
            _ => None,
        }
    }

    fn x_wr_reg(&mut self, r: Register, v: V) -> Option<()> {
        let (loc, bits, hi) = gpr(r)?;
        let v = self.zx(v, Ty::int(bits));
        match bits {
            64 => self.set(loc, v),
            32 => {
                let z = self.emit(Op::Zext, Ty::I64, &[v]);
                self.set(loc, z);
            }
            _ if hi => {
                let old = self.get(loc);
                let m = self.c(Ty::I64, !0xff00u64);
                let cl = self.bin(Op::And, old, m);
                let z = self.emit(Op::Zext, Ty::I64, &[v]);
                let c8 = self.c(Ty::I64, 8);
                let sh = self.bin(Op::Shl, z, c8);
                let n = self.bin(Op::Or, cl, sh);
                self.set(loc, n);
            }
            _ => {
                let old = self.get(loc);
                let n = self.emit(Op::InsLow, Ty::I64, &[old, v]);
                self.set(loc, n);
            }
        }
        Some(())
    }

    fn x_wr(&mut self, ins: &Instruction, i: u32, v: V) -> Option<()> {
        match ins.op_kind(i) {
            OpKind::Register => self.x_wr_reg(ins.op_register(i), v),
            OpKind::Memory => {
                let a = self.x_ea(ins)?;
                self.store(a, v);
                Some(())
            }
            _ => None,
        }
    }

    fn x_flags(&mut self, kind: FlagKind, a: V, b: V) {
        let fl = self.emit(Op::Flags(kind), Ty::Flags, &[a, b]);
        self.set(LOC_FLAGS, fl);
    }
    fn x_flags1(&mut self, kind: FlagKind, a: V) {
        let fl = self.emit(Op::Flags(kind), Ty::Flags, &[a]);
        self.set(LOC_FLAGS, fl);
    }

    fn x_cond(&mut self, cc: Cc) -> V {
        let fl = self.get(LOC_FLAGS);
        self.emit(Op::Cond(cc), Ty::I1, &[fl])
    }

    /// Scalar float read of operand `i` (xmm register or memory).
    fn x_rd_f(&mut self, ins: &Instruction, i: u32, fty: Ty) -> Option<V> {
        match ins.op_kind(i) {
            OpKind::Register => {
                let loc = xmm(ins.op_register(i))?;
                let v = self.get(loc);
                Some(self.emit(Op::VecTo, fty, &[v]))
            }
            OpKind::Memory => {
                let a = self.x_ea(ins)?;
                Some(self.load(a, fty))
            }
            _ => None,
        }
    }

    fn x_wr_x(&mut self, r: Register, scalar: V) -> Option<()> {
        let loc = xmm(r)?;
        let v = self.emit(Op::VecFrom, Ty::Vec, &[scalar]);
        self.set(loc, v);
        Some(())
    }

    /// 16 bytes of constant data behind a rip-relative / absolute memory operand.
    fn x_const_mem(&mut self, ins: &Instruction) -> Option<[u8; 16]> {
        let addr = if ins.is_ip_rel_memory_operand() {
            ins.ip_rel_memory_address()
        } else if ins.memory_base() == Register::None && ins.memory_index() == Register::None {
            ins.memory_displacement64()
        } else {
            return None;
        };
        let d = self.ctx.read(addr, 16)?;
        d.get(..16)?.try_into().ok()
    }
}

/// Lift one instruction. `None`: no semantics (caller emits asm). `Some(ctl)`: lifted;
/// `ctl` is the branch condition or indirect jump target when the instruction is one.
pub(crate) fn lift_insn(l: &mut Lifter, ins: &Instruction, d: &Dec) -> Option<Option<V>> {
    use Mnemonic as M;
    if ins.has_xacquire_prefix() || ins.has_xrelease_prefix() {
        return None;
    }
    let m = ins.mnemonic();
    // Atomic read-modify-write on memory.
    let mem0 = ins.op_count() >= 1 && ins.op0_kind() == OpKind::Memory;
    if mem0 && (ins.has_lock_prefix() || m == M::Xchg || m == M::Cmpxchg) {
        return lift_atomic(l, ins);
    }
    if ins.has_lock_prefix() {
        return None;
    }
    match m {
        M::Nop | M::Endbr64 | M::Endbr32 | M::Vzeroupper => {}
        M::Mov => {
            let ty = l.x_op_ty(ins, 0).or_else(|| l.x_op_ty(ins, 1))?;
            let v = l.x_rd(ins, 1, ty)?;
            l.x_wr(ins, 0, v)?;
        }
        M::Movzx | M::Movsx | M::Movsxd => {
            let dt = l.x_op_ty(ins, 0)?;
            let st = l.x_op_ty(ins, 1)?;
            let v = l.x_rd(ins, 1, st)?;
            let e = if m == M::Movzx {
                l.zx(v, dt)
            } else {
                l.sx(v, dt)
            };
            l.x_wr(ins, 0, e)?;
        }
        M::Lea => {
            let dt = l.x_op_ty(ins, 0)?;
            if ins.segment_prefix() != Register::None {
                return None;
            }
            let a = l.x_ea(ins)?;
            let v = l.zx(a, dt);
            l.x_wr(ins, 0, v)?;
        }
        M::Add | M::Sub | M::And | M::Or | M::Xor | M::Cmp | M::Test | M::Adc | M::Sbb => {
            let ty = l.x_op_ty(ins, 0)?;
            let same = ins.op0_kind() == OpKind::Register
                && ins.op1_kind() == OpKind::Register
                && ins.op0_register() == ins.op1_register();
            if same && matches!(m, M::Xor | M::Sub) {
                let z = l.c(ty, 0);
                l.x_wr(ins, 0, z)?;
                let z2 = l.c(ty, 0);
                l.x_flags1(FlagKind::Logic, z2);
                return Some(None);
            }
            let a = l.x_rd(ins, 0, ty)?;
            let b = l.x_rd(ins, 1, ty)?;
            match m {
                M::Add => {
                    let r = l.bin(Op::Add, a, b);
                    l.x_wr(ins, 0, r)?;
                    l.x_flags(FlagKind::Add, a, b);
                }
                M::Sub => {
                    let r = l.bin(Op::Sub, a, b);
                    l.x_wr(ins, 0, r)?;
                    l.x_flags(FlagKind::Sub, a, b);
                }
                M::Cmp => l.x_flags(FlagKind::Sub, a, b),
                M::Test => {
                    let r = if same { a } else { l.bin(Op::And, a, b) };
                    l.x_flags1(FlagKind::Logic, r);
                }
                M::And | M::Or | M::Xor => {
                    let op = match m {
                        M::And => Op::And,
                        M::Or => Op::Or,
                        _ => Op::Xor,
                    };
                    let r = l.bin(op, a, b);
                    l.x_wr(ins, 0, r)?;
                    l.x_flags1(FlagKind::Logic, r);
                }
                _ => {
                    // adc / sbb
                    let cf = l.x_cond(Cc::B);
                    let cz = l.zx(cf, ty);
                    let op = if m == M::Adc { Op::Add } else { Op::Sub };
                    let t = l.bin(op, a, b);
                    let r = l.bin(op, t, cz);
                    l.x_wr(ins, 0, r)?;
                    l.x_flags1(FlagKind::Result, r);
                }
            }
        }
        M::Inc | M::Dec => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let one = l.c(ty, 1);
            let r = l.bin(if m == M::Inc { Op::Add } else { Op::Sub }, a, one);
            l.x_wr(ins, 0, r)?;
            let one2 = l.c(ty, 1);
            l.x_flags(
                if m == M::Inc {
                    FlagKind::Inc
                } else {
                    FlagKind::Dec
                },
                a,
                one2,
            );
        }
        M::Neg => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let r = l.un(Op::Neg, a);
            l.x_wr(ins, 0, r)?;
            let z = l.c(ty, 0);
            l.x_flags(FlagKind::Sub, z, a);
        }
        M::Not => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let r = l.un(Op::Not, a);
            l.x_wr(ins, 0, r)?;
        }
        M::Shl | M::Sal | M::Shr | M::Sar | M::Rol | M::Ror => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let mask = if ty == Ty::I64 { 63 } else { 31 };
            let cnt = if is_imm(ins.op1_kind()) {
                let c = ins.immediate(1) & mask;
                if c == 0 {
                    return Some(None);
                }
                l.c(ty, c)
            } else if ins.op1_kind() == OpKind::Register && ins.op1_register() == Register::CL {
                // The count is rcx masked to 5/6 bits; the mask is not shown.
                let rcx = l.get(1);
                l.zx(rcx, ty)
            } else {
                return None;
            };
            let op = match m {
                M::Shl | M::Sal => Op::Shl,
                M::Shr => Op::LShr,
                M::Sar => Op::AShr,
                M::Rol => Op::Rotl,
                _ => Op::Rotr,
            };
            let r = l.bin(op, a, cnt);
            l.x_wr(ins, 0, r)?;
            if matches!(m, M::Rol | M::Ror) {
                l.x_flags1(FlagKind::Other, r);
            } else {
                l.x_flags1(FlagKind::Result, r);
            }
        }
        M::Imul => {
            let ty = l.x_op_ty(ins, 0)?;
            match ins.op_count() {
                1 => {
                    let s = l.x_rd(ins, 0, ty)?;
                    x_widening_mul(l, ty, s, true)?;
                }
                2 => {
                    let a = l.x_rd(ins, 0, ty)?;
                    let b = l.x_rd(ins, 1, ty)?;
                    let r = l.bin(Op::Mul, a, b);
                    l.x_wr(ins, 0, r)?;
                    l.x_flags(FlagKind::Other, a, b);
                }
                _ => {
                    let a = l.x_rd(ins, 1, ty)?;
                    let b = l.x_rd(ins, 2, ty)?;
                    let r = l.bin(Op::Mul, a, b);
                    l.x_wr(ins, 0, r)?;
                    l.x_flags(FlagKind::Other, a, b);
                }
            }
        }
        M::Mul => {
            let ty = l.x_op_ty(ins, 0)?;
            let s = l.x_rd(ins, 0, ty)?;
            x_widening_mul(l, ty, s, false)?;
        }
        M::Div | M::Idiv => {
            let ty = l.x_op_ty(ins, 0)?;
            if ty != Ty::I64 && ty != Ty::I32 {
                return None;
            }
            let s = l.x_rd(ins, 0, ty)?;
            let lo = l.x_rd_reg(if ty == Ty::I64 {
                Register::RAX
            } else {
                Register::EAX
            })?;
            let hi = l.x_rd_reg(if ty == Ty::I64 {
                Register::RDX
            } else {
                Register::EDX
            })?;
            let (qn, rn) = if m == M::Div {
                ("__udiv", "__urem")
            } else {
                ("__sdiv", "__srem")
            };
            let q = l.intrin(qn, ty, &[hi, lo, s]);
            let r = l.intrin(rn, ty, &[hi, lo, s]);
            l.x_wr_reg(
                if ty == Ty::I64 {
                    Register::RAX
                } else {
                    Register::EAX
                },
                q,
            )?;
            l.x_wr_reg(
                if ty == Ty::I64 {
                    Register::RDX
                } else {
                    Register::EDX
                },
                r,
            )?;
            let c = l.emit(Op::Clobber(LOC_FLAGS), Ty::Flags, &[]);
            l.set(LOC_FLAGS, c);
        }
        M::Cdq => {
            let a = l.x_rd_reg(Register::EAX)?;
            let c = l.c(Ty::I32, 31);
            let r = l.bin(Op::AShr, a, c);
            l.x_wr_reg(Register::EDX, r)?;
        }
        M::Cqo => {
            let a = l.get(0);
            let c = l.c(Ty::I64, 63);
            let r = l.bin(Op::AShr, a, c);
            l.set(2, r);
        }
        M::Cdqe => {
            let a = l.x_rd_reg(Register::EAX)?;
            let r = l.sx(a, Ty::I64);
            l.set(0, r);
        }
        M::Cwde => {
            let a = l.x_rd_reg(Register::AX)?;
            let r = l.sx(a, Ty::I32);
            l.x_wr_reg(Register::EAX, r)?;
        }
        M::Push => {
            let v = match ins.op0_kind() {
                OpKind::Register => {
                    let (_, bits, _) = gpr(ins.op0_register())?;
                    if bits != 64 {
                        return None;
                    }
                    l.x_rd(ins, 0, Ty::I64)?
                }
                OpKind::Memory => {
                    if ins.memory_size().size() != 8 {
                        return None;
                    }
                    l.x_rd(ins, 0, Ty::I64)?
                }
                k if is_imm(k) => l.c(Ty::I64, ins.immediate(0)),
                _ => return None,
            };
            let sp = l.get(4);
            let c = l.c(Ty::I64, (-8i64) as u64);
            let nsp = l.bin(Op::Add, sp, c);
            l.store(nsp, v);
            l.set(4, nsp);
        }
        M::Pop => {
            if l.x_op_ty(ins, 0)? != Ty::I64 {
                return None;
            }
            let sp = l.get(4);
            let v = l.load(sp, Ty::I64);
            let c = l.c(Ty::I64, 8);
            let nsp = l.bin(Op::Add, sp, c);
            l.set(4, nsp);
            l.x_wr(ins, 0, v)?;
        }
        M::Leave => {
            let bp = l.get(5);
            let v = l.load(bp, Ty::I64);
            let c = l.c(Ty::I64, 8);
            let nsp = l.bin(Op::Add, bp, c);
            l.set(4, nsp);
            l.set(5, v);
        }
        M::Call => match d.kind {
            InsnKind::Call => {
                let t = d.target?;
                let tv = l.emit(Op::Addr(t), Ty::I64, &[]);
                l.call(tv, Some(t), false);
            }
            _ => {
                if l.x_op_ty(ins, 0)? != Ty::I64 {
                    return None;
                }
                let t = l.x_rd(ins, 0, Ty::I64)?;
                l.call(t, None, false);
            }
        },
        M::Ret => {}
        M::Jmp => match d.kind {
            InsnKind::Jump => {}
            _ => {
                if l.x_op_ty(ins, 0)? != Ty::I64 {
                    return None;
                }
                let t = l.x_rd(ins, 0, Ty::I64)?;
                return Some(Some(t));
            }
        },
        M::Jrcxz => {
            let c = l.get(1);
            let z = l.c(Ty::I64, 0);
            return Some(Some(l.cmp(Op::Eq, c, z)));
        }
        M::Jecxz => {
            let c = l.x_rd_reg(Register::ECX)?;
            let z = l.c(Ty::I32, 0);
            return Some(Some(l.cmp(Op::Eq, c, z)));
        }
        M::Loop => {
            let c = l.get(1);
            let one = l.c(Ty::I64, 1);
            let n = l.bin(Op::Sub, c, one);
            l.set(1, n);
            let z = l.c(Ty::I64, 0);
            return Some(Some(l.cmp(Op::Ne, n, z)));
        }
        M::Ud2 | M::Ud0 | M::Ud1 | M::Int3 | M::Hlt => {
            let name = if m == M::Hlt {
                "__halt"
            } else {
                "__builtin_trap"
            };
            l.intrin_se(name, Ty::Void, &[]);
        }
        M::Xchg => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let b = l.x_rd(ins, 1, ty)?;
            l.x_wr(ins, 0, b)?;
            l.x_wr(ins, 1, a)?;
        }
        M::Bt => {
            if ins.op0_kind() != OpKind::Register {
                return None;
            }
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let b = if is_imm(ins.op1_kind()) {
                l.c(ty, ins.immediate(1) & (ty.bits() as u64 - 1))
            } else {
                l.x_rd(ins, 1, ty)?
            };
            l.x_flags(FlagKind::Bt, a, b);
        }
        M::Bsf | M::Bsr | M::Tzcnt | M::Lzcnt | M::Popcnt => {
            let ty = l.x_op_ty(ins, 0)?;
            if ty != Ty::I64 && ty != Ty::I32 {
                return None;
            }
            let a = l.x_rd(ins, 1, ty)?;
            let wide = ty == Ty::I64;
            let name = match (m, wide) {
                (M::Bsf, false) | (M::Tzcnt, false) => "__builtin_ctz",
                (M::Bsf, true) | (M::Tzcnt, true) => "__builtin_ctzl",
                (M::Bsr, false) => "__bsr32",
                (M::Bsr, true) => "__bsr64",
                (M::Lzcnt, false) => "__builtin_clz",
                (M::Lzcnt, true) => "__builtin_clzl",
                (_, false) => "__builtin_popcount",
                (_, true) => "__builtin_popcountl",
            };
            let r = l.intrin(name, ty, &[a]);
            l.x_wr(ins, 0, r)?;
            // ZF reflects the source (bsf/bsr) or the result; only e/ne are meaningful.
            if matches!(m, M::Bsf | M::Bsr | M::Popcnt) {
                l.x_flags1(FlagKind::Result, a);
            } else {
                l.x_flags1(FlagKind::Result, r);
            }
        }
        M::Bswap => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let r = l.intrin(
                if ty == Ty::I64 {
                    "__builtin_bswap64"
                } else {
                    "__builtin_bswap32"
                },
                ty,
                &[a],
            );
            l.x_wr(ins, 0, r)?;
        }
        M::Syscall => {
            x_syscall(l);
        }
        M::Shlx | M::Shrx | M::Sarx | M::Rorx => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 1, ty)?;
            let cnt = if is_imm(ins.op2_kind()) {
                l.c(ty, ins.immediate(2) & (ty.bits() as u64 - 1))
            } else {
                let (loc, _, _) = gpr(ins.op2_register())?;
                let r = l.get(loc);
                l.zx(r, ty)
            };
            let op = match m {
                M::Shlx => Op::Shl,
                M::Shrx => Op::LShr,
                M::Sarx => Op::AShr,
                _ => Op::Rotr,
            };
            let r = l.bin(op, a, cnt);
            l.x_wr(ins, 0, r)?;
        }
        M::Andn => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 1, ty)?;
            let b = l.x_rd(ins, 2, ty)?;
            let na = l.un(Op::Not, a);
            let r = l.bin(Op::And, na, b);
            l.x_wr(ins, 0, r)?;
            l.x_flags1(FlagKind::Logic, r);
        }
        M::Blsr | M::Blsi | M::Blsmsk => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 1, ty)?;
            let r = match m {
                M::Blsi => {
                    let n = l.un(Op::Neg, a);
                    l.bin(Op::And, a, n)
                }
                _ => {
                    let one = l.c(ty, 1);
                    let d = l.bin(Op::Sub, a, one);
                    l.bin(if m == M::Blsr { Op::And } else { Op::Xor }, a, d)
                }
            };
            l.x_wr(ins, 0, r)?;
            l.x_flags1(FlagKind::Result, r);
        }
        M::Bzhi => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 1, ty)?;
            let n = l.x_rd(ins, 2, ty)?;
            let r = l.intrin(
                if ty == Ty::I64 {
                    "_bzhi_u64"
                } else {
                    "_bzhi_u32"
                },
                ty,
                &[a, n],
            );
            l.x_wr(ins, 0, r)?;
            l.x_flags1(FlagKind::Result, r);
        }
        M::Bts | M::Btr | M::Btc => {
            if ins.op0_kind() != OpKind::Register {
                return None;
            }
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let b = if is_imm(ins.op1_kind()) {
                l.c(ty, ins.immediate(1) & (ty.bits() as u64 - 1))
            } else {
                l.x_rd(ins, 1, ty)?
            };
            let one = l.c(ty, 1);
            let bit = l.bin(Op::Shl, one, b);
            let r = match m {
                M::Bts => l.bin(Op::Or, a, bit),
                M::Btc => l.bin(Op::Xor, a, bit),
                _ => {
                    let nb = l.un(Op::Not, bit);
                    l.bin(Op::And, a, nb)
                }
            };
            l.x_wr(ins, 0, r)?;
            l.x_flags(FlagKind::Bt, a, b);
        }
        M::Shld | M::Shrd => {
            let ty = l.x_op_ty(ins, 0)?;
            let a = l.x_rd(ins, 0, ty)?;
            let b = l.x_rd(ins, 1, ty)?;
            let cnt = if is_imm(ins.op2_kind()) {
                l.c(ty, ins.immediate(2) & 63)
            } else {
                let rcx = l.get(1);
                l.zx(rcx, ty)
            };
            let r = l.intrin(
                if m == M::Shld { "__shld" } else { "__shrd" },
                ty,
                &[a, b, cnt],
            );
            l.x_wr(ins, 0, r)?;
            l.x_flags1(FlagKind::Result, r);
        }
        M::Movbe => {
            let ty = l.x_op_ty(ins, 0)?;
            let v = l.x_rd(ins, 1, ty)?;
            let name = match ty {
                Ty::I64 => "__builtin_bswap64",
                Ty::I32 => "__builtin_bswap32",
                _ => "__builtin_bswap16",
            };
            let r = l.intrin(name, ty, &[v]);
            l.x_wr(ins, 0, r)?;
        }
        M::Prefetcht0 | M::Prefetcht1 | M::Prefetcht2 | M::Prefetchnta | M::Prefetchw => {
            let a = l.x_ea(ins)?;
            l.intrin_se("__builtin_prefetch", Ty::Void, &[a]);
        }
        M::Sfence | M::Lfence | M::Mfence | M::Pause => {
            let name = match m {
                M::Sfence => "_mm_sfence",
                M::Lfence => "_mm_lfence",
                M::Mfence => "_mm_mfence",
                _ => "_mm_pause",
            };
            l.intrin_se(name, Ty::Void, &[]);
        }
        M::Movsb | M::Movsw | M::Movsq | M::Stosb | M::Stosw | M::Stosd | M::Stosq => {
            return x_rep_string(l, ins);
        }
        M::Movsd
            if matches!(
                ins.op0_kind(),
                OpKind::MemoryESRDI | OpKind::MemoryESEDI | OpKind::MemoryESDI
            ) =>
        {
            return x_rep_string(l, ins);
        }
        _ => {
            if let Some(cc) = cc_of(ins.condition_code()) {
                if ins.is_jcc_short_or_near() {
                    return Some(Some(l.x_cond(cc)));
                }
                if is_setcc(m) {
                    let c = l.x_cond(cc);
                    let v = l.zx(c, Ty::I8);
                    l.x_wr(ins, 0, v)?;
                    return Some(None);
                }
                if is_cmovcc(m) {
                    let ty = l.x_op_ty(ins, 0)?;
                    let a = l.x_rd(ins, 0, ty)?;
                    let b = l.x_rd(ins, 1, ty)?;
                    let c = l.x_cond(cc);
                    let r = l.emit(Op::Select, ty, &[c, b, a]);
                    l.x_wr(ins, 0, r)?;
                    return Some(None);
                }
                return None;
            }
            return lift_sse(l, ins);
        }
    }
    Some(None)
}

/// `lock`-prefixed memory updates, `xchg` and `cmpxchg` as named atomic operations
/// (`__atomic_fetch_add_4(&x, n)` and friends, in the spirit of the GCC builtins).
fn lift_atomic(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    use Mnemonic as M;
    let m = ins.mnemonic();
    let ty = l.x_op_ty(ins, 0)?;
    let sz = ty.bytes();
    let addr = l.x_ea(ins)?;
    match m {
        M::Xchg => {
            let v = l.x_rd(ins, 1, ty)?;
            let old = l.intrin_se(&format!("__atomic_exchange_{sz}"), ty, &[addr, v]);
            l.x_wr(ins, 1, old)?;
        }
        M::Cmpxchg => {
            let acc = match ty {
                Ty::I64 => Register::RAX,
                Ty::I32 => Register::EAX,
                Ty::I16 => Register::AX,
                _ => Register::AL,
            };
            let expected = l.x_rd_reg(acc)?;
            let new = l.x_rd(ins, 1, ty)?;
            let old = l.intrin_se(
                &format!("__sync_val_compare_and_swap_{sz}"),
                ty,
                &[addr, expected, new],
            );
            l.x_wr_reg(acc, old)?;
            // ZF: the exchange happened.
            l.x_flags(FlagKind::Sub, expected, old);
        }
        M::Xadd => {
            let v = l.x_rd(ins, 1, ty)?;
            let old = l.intrin_se(&format!("__atomic_fetch_add_{sz}"), ty, &[addr, v]);
            l.x_wr(ins, 1, old)?;
            l.x_flags(FlagKind::Add, old, v);
        }
        M::Add | M::Sub | M::And | M::Or | M::Xor | M::Inc | M::Dec | M::Neg | M::Not => {
            let (name, v) = match m {
                M::Inc => ("add", l.c(ty, 1)),
                M::Dec => ("sub", l.c(ty, 1)),
                M::Neg | M::Not => return None,
                _ => {
                    let n = match m {
                        M::Add => "add",
                        M::Sub => "sub",
                        M::And => "and",
                        M::Or => "or",
                        _ => "xor",
                    };
                    (n, l.x_rd(ins, 1, ty)?)
                }
            };
            let new = l.intrin_se(&format!("__atomic_{name}_fetch_{sz}"), ty, &[addr, v]);
            // Only the zero and sign flags of the result are modelled.
            l.x_flags1(FlagKind::Result, new);
        }
        _ => return None,
    }
    Some(None)
}

fn x_widening_mul(l: &mut Lifter, ty: Ty, s: V, signed: bool) -> Option<()> {
    match ty {
        Ty::I64 => {
            let a = l.get(0);
            let lo = l.bin(Op::Mul, a, s);
            let hi = l.bin(if signed { Op::MulHS } else { Op::MulHU }, a, s);
            l.set(0, lo);
            l.set(2, hi);
            l.x_flags(FlagKind::Other, a, s);
        }
        Ty::I32 => {
            let a = l.x_rd_reg(Register::EAX)?;
            let (a64, s64) = if signed {
                (l.sx(a, Ty::I64), l.sx(s, Ty::I64))
            } else {
                (l.zx(a, Ty::I64), l.zx(s, Ty::I64))
            };
            let p = l.bin(Op::Mul, a64, s64);
            let lo = l.zx(p, Ty::I32);
            let c = l.c(Ty::I64, 32);
            let h = l.bin(Op::LShr, p, c);
            let hi = l.zx(h, Ty::I32);
            l.x_wr_reg(Register::EAX, lo)?;
            l.x_wr_reg(Register::EDX, hi)?;
            l.x_flags(FlagKind::Other, a, s);
        }
        _ => return None,
    }
    Some(())
}

/// `rep movs` / `rep stos` with 64-bit addressing, direction flag assumed clear.
fn x_rep_string(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    use Mnemonic as M;
    if !ins.has_rep_prefix() || ins.has_repne_prefix() || ins.op0_kind() != OpKind::MemoryESRDI {
        return None;
    }
    let m = ins.mnemonic();
    let (size, sfx) = match m {
        M::Movsb | M::Stosb => (1u64, "b"),
        M::Movsw | M::Stosw => (2, "w"),
        M::Movsd | M::Stosd => (4, "d"),
        _ => (8, "q"),
    };
    let is_movs = matches!(m, M::Movsb | M::Movsw | M::Movsd | M::Movsq);
    let rdi = l.get(7);
    let rcx = l.get(1);
    let bytes = if size == 1 {
        rcx
    } else {
        let k = l.c(Ty::I64, size);
        l.bin(Op::Mul, rcx, k)
    };
    if is_movs {
        let rsi = l.get(6);
        l.intrin_se(&format!("__rep_movs{sfx}"), Ty::Void, &[rdi, rsi, rcx]);
        let n = l.bin(Op::Add, rsi, bytes);
        l.set(6, n);
    } else {
        let acc = l.get(0);
        let val = l.zx(acc, Ty::int(size as u32 * 8));
        l.intrin_se(&format!("__rep_stos{sfx}"), Ty::Void, &[rdi, val, rcx]);
    }
    let n = l.bin(Op::Add, rdi, bytes);
    l.set(7, n);
    let z = l.c(Ty::I64, 0);
    l.set(1, z);
    Some(None)
}

fn x_syscall(l: &mut Lifter) {
    // Modelled as a call whose candidates are the syscall number and argument
    // registers; only rax, rcx and r11 change.
    let sp = l.get(4);
    let t = l.emit(Op::Const(0), Ty::I64, &[]);
    let mut args = vec![t, sp];
    for r in [0u32, 7, 6, 2, 10, 8, 9] {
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
    l.set(0, call);
    for r in [1u32, 11] {
        let c = l.emit(Op::Clobber(r), Ty::I64, &[]);
        l.set(r, c);
    }
}

fn lift_sse(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    use Mnemonic as M;
    let m = ins.mnemonic();
    let r0 = if ins.op0_kind() == OpKind::Register {
        ins.op0_register()
    } else {
        Register::None
    };
    let r1 = if ins.op_count() > 1 && ins.op1_kind() == OpKind::Register {
        ins.op1_register()
    } else {
        Register::None
    };
    match m {
        M::Movss | M::Movsd => {
            let fty = if m == M::Movss { Ty::F32 } else { Ty::F64 };
            if r0.is_xmm() {
                let v = l.x_rd_f(ins, 1, fty)?;
                l.x_wr_x(r0, v)?;
            } else if ins.op0_kind() == OpKind::Memory && r1.is_xmm() {
                let v = l.x_rd_f(ins, 1, fty)?;
                let a = l.x_ea(ins)?;
                l.store(a, v);
            } else {
                return None;
            }
        }
        M::Movaps | M::Movups | M::Movapd | M::Movupd | M::Movdqa | M::Movdqu => {
            if r0.is_xmm() && r1.is_xmm() {
                let v = l.get(xmm(r1)?);
                l.set(xmm(r0)?, v);
            } else if r0.is_xmm() && ins.op1_kind() == OpKind::Memory {
                let a = l.x_ea(ins)?;
                let v = l.load(a, Ty::Vec);
                l.set(xmm(r0)?, v);
            } else if ins.op0_kind() == OpKind::Memory && r1.is_xmm() {
                let v = l.get(xmm(r1)?);
                let a = l.x_ea(ins)?;
                l.store(a, v);
            } else {
                return None;
            }
        }
        M::Movq | M::Movd => {
            let ity = if m == M::Movq { Ty::I64 } else { Ty::I32 };
            if r0.is_xmm() {
                let v = if r1.is_xmm() {
                    let s = l.get(xmm(r1)?);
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
                let s = l.get(xmm(r1)?);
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
        M::Addss | M::Subss | M::Mulss | M::Divss | M::Addsd | M::Subsd | M::Mulsd | M::Divsd => {
            let fty = if matches!(m, M::Addss | M::Subss | M::Mulss | M::Divss) {
                Ty::F32
            } else {
                Ty::F64
            };
            let a = l.x_rd_f(ins, 0, fty)?;
            let b = l.x_rd_f(ins, 1, fty)?;
            let op = match m {
                M::Addss | M::Addsd => Op::FAdd,
                M::Subss | M::Subsd => Op::FSub,
                M::Mulss | M::Mulsd => Op::FMul,
                _ => Op::FDiv,
            };
            let r = l.emit(op, fty, &[a, b]);
            l.x_wr_x(r0, r)?;
        }
        M::Sqrtss | M::Sqrtsd => {
            let fty = if m == M::Sqrtss { Ty::F32 } else { Ty::F64 };
            let b = l.x_rd_f(ins, 1, fty)?;
            let r = l.emit(Op::FSqrt, fty, &[b]);
            l.x_wr_x(r0, r)?;
        }
        M::Minss | M::Minsd | M::Maxss | M::Maxsd => {
            let fty = if matches!(m, M::Minss | M::Maxss) {
                Ty::F32
            } else {
                Ty::F64
            };
            let a = l.x_rd_f(ins, 0, fty)?;
            let b = l.x_rd_f(ins, 1, fty)?;
            let c = if matches!(m, M::Minss | M::Minsd) {
                l.emit(Op::FLt, Ty::I1, &[a, b])
            } else {
                l.emit(Op::FLt, Ty::I1, &[b, a])
            };
            let r = l.emit(Op::Select, fty, &[c, a, b]);
            l.x_wr_x(r0, r)?;
        }
        M::Ucomiss | M::Ucomisd | M::Comiss | M::Comisd => {
            let fty = if matches!(m, M::Ucomiss | M::Comiss) {
                Ty::F32
            } else {
                Ty::F64
            };
            let a = l.x_rd_f(ins, 0, fty)?;
            let b = l.x_rd_f(ins, 1, fty)?;
            l.x_flags(FlagKind::FCmp, a, b);
        }
        M::Cvtsi2sd | M::Cvtsi2ss => {
            let fty = if m == M::Cvtsi2ss { Ty::F32 } else { Ty::F64 };
            let ity = l.x_op_ty(ins, 1)?;
            if ity != Ty::I32 && ity != Ty::I64 {
                return None;
            }
            let v = l.x_rd(ins, 1, ity)?;
            let r = l.emit(Op::SToF, fty, &[v]);
            l.x_wr_x(r0, r)?;
        }
        M::Cvttsd2si | M::Cvttss2si | M::Cvtsd2si | M::Cvtss2si => {
            let fty = if matches!(m, M::Cvttss2si | M::Cvtss2si) {
                Ty::F32
            } else {
                Ty::F64
            };
            let ity = l.x_op_ty(ins, 0)?;
            let b = l.x_rd_f(ins, 1, fty)?;
            let r = if matches!(m, M::Cvttsd2si | M::Cvttss2si) {
                l.emit(Op::FToS, ity, &[b])
            } else {
                l.intrin(if ity == Ty::I64 { "llrint" } else { "lrint" }, ity, &[b])
            };
            l.x_wr_reg(r0, r)?;
        }
        M::Cvtss2sd | M::Cvtsd2ss => {
            let (from, to) = if m == M::Cvtss2sd {
                (Ty::F32, Ty::F64)
            } else {
                (Ty::F64, Ty::F32)
            };
            let b = l.x_rd_f(ins, 1, from)?;
            let r = l.emit(Op::FConv, to, &[b]);
            l.x_wr_x(r0, r)?;
        }
        M::Xorps | M::Xorpd | M::Pxor | M::Andps | M::Andpd | M::Pand => {
            let is_xor = matches!(m, M::Xorps | M::Xorpd | M::Pxor);
            if is_xor && r0.is_xmm() && r0 == r1 {
                let z = l.emit(Op::Const(0), Ty::Vec, &[]);
                l.set(xmm(r0)?, z);
                return Some(None);
            }
            if !r0.is_xmm() || ins.op1_kind() != OpKind::Memory {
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
            let a = l.x_rd_f(ins, 0, fty)?;
            let r = l.emit(op, fty, &[a]);
            l.x_wr_x(r0, r)?;
        }
        _ => return lift_vec_generic(l, ins),
    }
    Some(None)
}

/// Packed / vector instructions without scalar meaning here are kept as pure, named
/// operations on whole register values (`pshufd(x, 0xe8)`): the data flow is exact even
/// though the operation itself is opaque. Only instructions whose every register use
/// is an explicit operand and that leave the flags alone qualify.
fn lift_vec_generic(l: &mut Lifter, ins: &Instruction) -> Option<Option<V>> {
    if ins.rflags_modified() != 0 || ins.rflags_read() != 0 {
        return None;
    }
    let n = ins.op_count();
    if n == 0 || n > 4 || ins.op0_kind() != OpKind::Register {
        return None;
    }
    let vloc = |r: Register| -> Option<u32> {
        if (r.is_xmm() || r.is_ymm()) && r.number() < 32 {
            Some(LOC_FREG + r.number() as u32)
        } else {
            None
        }
    };
    let mut explicit: Vec<u32> = Vec::new();
    let mut has_vec = false;
    let mut wide = false;
    for i in 0..n {
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                if let Some(loc) = vloc(r) {
                    has_vec = true;
                    wide |= r.is_ymm();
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
                    let (loc, bits, _) = gpr(r)?;
                    if bits != 64 {
                        return None;
                    }
                    explicit.push(loc);
                }
            }
            k if is_imm(k) => {}
            _ => return None,
        }
    }
    if !has_vec {
        return None;
    }
    let op0_read;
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
            } else if r.is_xmm() || r.is_ymm() || r.is_zmm() {
                LOC_FREG + r.number() as u32
            } else if r == Register::RIP || r.is_segment_register() {
                continue;
            } else {
                return None;
            };
            if !explicit.contains(&loc) {
                return None;
            }
        }
        op0_read = !matches!(
            info.op0_access(),
            OpAccess::Write | OpAccess::None | OpAccess::NoMemAccess
        );
    }
    let mut args: Vec<V> = Vec::new();
    for i in 0..n {
        if i == 0 && !op0_read {
            continue;
        }
        match ins.op_kind(i) {
            OpKind::Register => {
                let r = ins.op_register(i);
                match vloc(r) {
                    Some(loc) => args.push(l.get(loc)),
                    None => args.push(l.x_rd_reg(r)?),
                }
            }
            OpKind::Memory => {
                let ty = match ins.memory_size().size() {
                    16 => Ty::Vec,
                    8 => Ty::I64,
                    4 => Ty::I32,
                    2 => Ty::I16,
                    1 => Ty::I8,
                    _ => return None,
                };
                let a = l.x_ea(ins)?;
                args.push(l.load(a, ty));
            }
            _ => args.push(l.c(Ty::I32, ins.immediate(i) & 0xff)),
        }
    }
    let mut name = format!("{:?}", ins.mnemonic()).to_lowercase();
    if wide {
        name.push_str("_256");
    }
    let r0 = ins.op0_register();
    match vloc(r0) {
        Some(loc) => {
            let v = l.intrin(&name, Ty::Vec, &args);
            l.set(loc, v);
        }
        None => {
            let (_, bits, _) = gpr(r0)?;
            if bits != 32 && bits != 64 {
                return None;
            }
            let v = l.intrin(&name, Ty::int(bits), &args);
            l.x_wr_reg(r0, v)?;
        }
    }
    Some(None)
}

/// Generic fallback: keep the instruction as text, but wire the registers it reads and
/// writes into the data flow so the surrounding code stays correct.
pub(crate) fn lift_asm(l: &mut Lifter, ins: &Instruction, text: &str) {
    let mut reads: Vec<u32> = Vec::new();
    let mut writes: Vec<u32> = Vec::new();
    {
        let info = l.x86info.info(ins);
        for ur in info.used_registers() {
            let r = ur.register();
            let (loc, partial) = if r.is_gpr() {
                let n = r.full_register().number() as u32;
                if n >= 16 {
                    continue;
                }
                (n, r.size() < 4)
            } else if r.is_xmm() || r.is_ymm() || r.is_zmm() {
                let n = r.number() as u32;
                if n >= 32 {
                    continue;
                }
                (LOC_FREG + n, false)
            } else {
                continue;
            };
            let (rd, wr) = match ur.access() {
                OpAccess::Read | OpAccess::CondRead => (true, false),
                OpAccess::Write => (partial, true),
                OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite => (true, true),
                _ => (false, false),
            };
            if rd && !reads.contains(&loc) {
                reads.push(loc);
            }
            if wr && !writes.contains(&loc) {
                writes.push(loc);
            }
        }
    }
    if ins.rflags_read() != 0 {
        reads.push(LOC_FLAGS);
    }
    let clobber = ins.rflags_modified() != 0;
    l.asm(text, &reads, &writes, clobber);
}
