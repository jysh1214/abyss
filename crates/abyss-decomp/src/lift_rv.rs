//! RV64GC semantics, with the half precision of Zfh.

use crate::dis::Dec;
use crate::ir::*;
use crate::lift::Lifter;
use crate::rv::{Op as R, RvInsn};
use crate::InsnKind;

impl<'a> Lifter<'a> {
    pub(crate) fn r_get(&mut self, r: u8) -> V {
        if r == 0 {
            self.c(Ty::I64, 0)
        } else {
            self.get(r as u32)
        }
    }
    pub(crate) fn r_set(&mut self, r: u8, v: V) {
        if r != 0 {
            let v = if self.f.ty(v) == Ty::I64 {
                v
            } else {
                self.emit(Op::Sext, Ty::I64, &[v])
            };
            self.set(r as u32, v);
        }
    }
    pub(crate) fn r_get32(&mut self, r: u8) -> V {
        let v = self.r_get(r);
        self.emit(Op::Trunc, Ty::I32, &[v])
    }
    pub(crate) fn r_fget(&mut self, r: u8, fty: Ty) -> V {
        let v = self.get(LOC_FREG + r as u32);
        self.emit(Op::VecTo, fty, &[v])
    }
    pub(crate) fn r_fset(&mut self, r: u8, v: V) {
        let w = self.emit(Op::VecFrom, Ty::Vec, &[v]);
        self.set(LOC_FREG + r as u32, w);
    }
    pub(crate) fn r_addr(&mut self, base: u8, imm: i64) -> V {
        let b = self.r_get(base);
        if imm == 0 {
            b
        } else {
            let c = self.c(Ty::I64, imm as u64);
            self.bin(Op::Add, b, c)
        }
    }
    pub(crate) fn r_bool(&mut self, c: V) -> V {
        self.emit(Op::Zext, Ty::I64, &[c])
    }
}

/// The float type an instruction works on.
pub(crate) fn fp_ty(i: &RvInsn) -> Ty {
    if i.half {
        Ty::F16
    } else if i.wide {
        Ty::F64
    } else {
        Ty::F32
    }
}

/// What the C library puts after the name of a function for this float type:
/// `sqrt`, `sqrtf`, `sqrtf16`.
pub(crate) fn libm_suffix(ty: Ty) -> &'static str {
    match ty {
        Ty::F16 => "f16",
        Ty::F32 => "f",
        _ => "",
    }
}

/// The rounding mode an instruction names for itself, when it is not the one in the
/// control register (`dyn`, which is what compiled arithmetic uses).
pub(crate) fn static_rm(rm: u8) -> Option<&'static str> {
    Some(match rm {
        0 => "rne",
        1 => "rtz",
        2 => "rdn",
        3 => "rup",
        4 => "rmm",
        _ => return None,
    })
}

/// The name the length of a vector register in bytes is read under.
pub(crate) const VLENB: &str = "__vlenb";

/// Does the instruction write a control and status register? `csrrs` and `csrrc`
/// with nothing to set or clear only read it.
fn csr_writes(i: &RvInsn) -> bool {
    match i.op {
        R::Csrrw | R::Csrrwi => true,
        R::Csrrs | R::Csrrc => i.rs1 != 0,
        R::Csrrsi | R::Csrrci => i.imm != 0,
        _ => false,
    }
}

const CSR_FRM: u16 = 0x002;
const CSR_FCSR: u16 = 0x003;
const CSR_VXRM: u16 = 0x00a;
const CSR_VCSR: u16 = 0x00f;
const CSR_VL: u16 = 0xc20;
const CSR_VTYPE: u16 = 0xc21;
const CSR_VLENB: u16 = 0xc22;

/// Does the instruction set the floating-point rounding mode?
pub(crate) fn writes_frm(i: &RvInsn) -> bool {
    csr_writes(i) && matches!(i.aux, CSR_FRM | CSR_FCSR)
}

/// The control and status registers. Most are named operations: `__csrr_x()` reads
/// one, `__csrw_x(v)` writes it, `__csrs_x(m)` and `__csrc_x(m)` set and clear bits;
/// `__csrrw_x(v)` and its kin do both and return what was there. Three are values:
/// `vl` and `vxrm`, which the vector instructions take as operands, and the length of
/// a vector register.
fn lift_csr(l: &mut Lifter, i: &RvInsn) {
    let imm = matches!(i.op, R::Csrrwi | R::Csrrsi | R::Csrrci);
    let kind = match i.op {
        R::Csrrw | R::Csrrwi => 'w',
        R::Csrrs | R::Csrrsi => 's',
        _ => 'c',
    };
    let writes = csr_writes(i);
    let src = |l: &mut Lifter| {
        if imm {
            l.c(Ty::I64, i.imm as u64)
        } else {
            l.r_get(i.rs1)
        }
    };
    match i.aux {
        // What the last vsetvli (or a load that stopped early) set.
        CSR_VL if !writes => {
            let v = l.get(LOC_VL);
            l.r_set(i.rd, v);
            return;
        }
        // The same for the whole run of the program.
        CSR_VLENB if !writes => {
            let v = l.intrin(VLENB, Ty::I64, &[]);
            l.r_set(i.rd, v);
            return;
        }
        // The type setting: a number where it is known here.
        CSR_VTYPE if !writes => {
            let v = match l.rvv_type {
                Some(z) => l.c(Ty::I64, z as u64),
                None => l.intrin("__vtype", Ty::I64, &[]),
            };
            l.r_set(i.rd, v);
            return;
        }
        // The fixed-point rounding mode: two bits, which the instructions that
        // round by it take as an operand.
        CSR_VXRM => {
            let old = l.get(LOC_VXRM);
            if writes {
                let s = src(l);
                let new = match kind {
                    'w' => s,
                    's' => l.bin(Op::Or, old, s),
                    _ => {
                        let n = l.un(Op::Not, s);
                        l.bin(Op::And, old, n)
                    }
                };
                let three = l.c(Ty::I64, 3);
                let new = l.bin(Op::And, new, three);
                l.set(LOC_VXRM, new);
            }
            l.r_set(i.rd, old);
            return;
        }
        _ => {}
    }
    let csr = crate::rv::csr_name(i.aux);
    let name = match (i.aux, writes, i.rd) {
        (0xc00, false, _) => "__rdcycle".to_string(),
        (0xc01, false, _) => "__rdtime".to_string(),
        (0xc02, false, _) => "__rdinstret".to_string(),
        (_, false, _) => format!("__csrr_{csr}"),
        (_, true, 0) => format!("__csr{kind}_{csr}"),
        _ => format!("__csrr{kind}_{csr}"),
    };
    let v = if writes {
        let s = src(l);
        let v = l.intrin_se(&name, Ty::I64, &[s]);
        // The rounding modes kept in two of them, for what rounds by them.
        let field = match i.aux {
            CSR_FRM => Some((LOC_FRM, 0u64, 7u64)),
            CSR_FCSR => Some((LOC_FRM, 5, 7)),
            CSR_VCSR => Some((LOC_VXRM, 1, 3)),
            _ => None,
        };
        if let Some((loc, shift, mask)) = field {
            let new = if kind == 'w' {
                let sh = l.c(Ty::I64, shift);
                let x = l.bin(Op::LShr, s, sh);
                let m = l.c(Ty::I64, mask);
                l.bin(Op::And, x, m)
            } else {
                l.emit(Op::Clobber(loc), Ty::I64, &[])
            };
            l.set(loc, new);
        }
        v
    } else {
        l.intrin_se(&name, Ty::I64, &[])
    };
    l.r_set(i.rd, v);
}

/// After the slots of the frame are values: the return address pushed on the shadow
/// stack on the way in and checked against it on the way out (Zicfiss) is what every
/// function built that way does, like saving the return address in its frame. It is
/// not shown; any other use of the shadow stack is.
pub(crate) fn drop_return_guards(f: &mut Func) -> bool {
    let mut changed = false;
    for b in 0..f.blocks.len() {
        for &v in &f.blocks[b].insts.clone() {
            let Op::IntrinSE(n) = f.op(v) else { continue };
            let name = f.strs[n as usize].as_str();
            if !matches!(name, "__sspush" | "__sspopchk") || f.args(v).len() != 1 {
                continue;
            }
            // The link registers as the caller left them.
            if matches!(f.op(f.arg(v, 0)), Op::Init(1 | 5)) {
                f.insts[v as usize].op = Op::Nop;
                f.insts[v as usize].args = Args::new(&[]);
                changed = true;
            }
        }
    }
    if changed {
        f.compact();
    }
    changed
}

/// What ends the name of an operation that rounds by the control register, in a
/// function that sets it: its last operand is the mode, as far as it is known. See
/// `resolve_rounding`.
pub(crate) const DYN: &str = "_dyn";

/// The operations that can be named that way.
const DYN_OPS: [&str; 6] = ["__fadd", "__fsub", "__fmul", "__fdiv", "__fsqrt", "__fma"];

/// How an instruction with rounding mode field `rm` rounds.
enum Rm {
    /// By the control register, which the function leaves alone.
    Default,
    /// By the mode the instruction names.
    Own(&'static str),
    /// By the control register, which the function sets: its value here.
    Register(V),
}

fn rounding(l: &mut Lifter, rm: u8) -> Rm {
    match static_rm(rm) {
        Some(s) => Rm::Own(s),
        None if l.uses_frm => Rm::Register(l.get(LOC_FRM)),
        None => Rm::Default,
    }
}

/// After simplification: an operation that rounds by the control register is named
/// after the mode where the function set a known one, and is the plain operation
/// where it did not (on entry, after a call, after the old mode is put back).
pub(crate) fn resolve_rounding(f: &mut Func) -> bool {
    let all: Vec<V> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
    let mut changed = false;
    for v in all {
        let Op::Intrin(n) = f.op(v) else { continue };
        let name = f.strs[n as usize].clone();
        let args = f.args(v).to_vec();
        let Some((&mode, rest)) = args.split_last() else { continue };
        let scalar = name.strip_suffix(DYN).filter(|b| DYN_OPS.contains(b));
        if let Some(base) = scalar {
            // Scalar arithmetic.
            let known = f.cst(mode).and_then(|k| static_rm(k as u8));
            match known {
                Some(rm) => {
                    let id = f.intern(&format!("{base}_{rm}"));
                    f.insts[v as usize].op = Op::Intrin(id);
                }
                None => {
                    let ty = f.ty(v);
                    f.insts[v as usize].op = match base {
                        "__fadd" => Op::FAdd,
                        "__fsub" => Op::FSub,
                        "__fmul" => Op::FMul,
                        "__fdiv" => Op::FDiv,
                        "__fsqrt" => Op::FSqrt,
                        _ => Op::Intrin(f.intern(&format!("fma{}", libm_suffix(ty)))),
                    };
                }
            }
            f.insts[v as usize].args = Args::new(rest);
            changed = true;
        } else if let (Some(base), 2) = (name.strip_prefix("__fcvt_").and_then(|n| n.strip_suffix(DYN)), args.len()) {
            // A conversion to an integer: named after the mode, or left as rounding
            // by the control register.
            if let Some(rm) = f.cst(mode).and_then(|k| static_rm(k as u8)) {
                f.insts[v as usize].op = match (rm, base.ends_with('u')) {
                    ("rtz", true) => Op::FToU,
                    ("rtz", false) => Op::FToS,
                    _ => Op::Intrin(f.intern(&format!("__fcvt_{base}_{rm}"))),
                };
            }
            f.insts[v as usize].args = Args::new(rest);
            changed = true;
        } else if crate::lift_rvv::takes_frm(&name) && args.len() >= 2 {
            // A vector operation: the mode is in front of the vector length.
            let at = args.len() - 2;
            if f.cst(args[at]).and_then(|k| static_rm(k as u8)).is_none() {
                let id = f.intern(&name.replacen(crate::lift_rvv::RM, "", 1));
                f.insts[v as usize].op = Op::Intrin(id);
                let mut rest = args.clone();
                rest.remove(at);
                f.insts[v as usize].args = Args::from_vec(rest);
                changed = true;
            }
        }
    }
    changed
}

/// `half`, `float` or `double`, for the names of conversions.
pub(crate) fn ty_word(ty: Ty) -> &'static str {
    match ty {
        Ty::F16 => "half",
        Ty::F32 => "float",
        _ => "double",
    }
}

pub(crate) fn lift_insn(l: &mut Lifter, i: &RvInsn, d: &Dec) -> Option<Option<V>> {
    let fty = fp_ty(i);
    let fsfx = libm_suffix(fty);
    match i.op {
        R::Invalid => return None,
        R::Vector => return crate::lift_rvv::lift_vector(l, i),
        R::Ext(x) => return crate::lift_rvx::lift_ext(l, i, x),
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
            // An addition into nothing of one of four registers: the hint that the
            // next access to memory is not soon followed by another near it
            // (Zihintntl).
            if i.op == R::Add && i.rd == 0 && i.rs1 == 0 && (2..=5).contains(&i.rs2) {
                let name = ["__ntl_p1", "__ntl_pall", "__ntl_s1", "__ntl_all"][i.rs2 as usize - 2];
                l.intrin_se(name, Ty::Void, &[]);
                return Some(None);
            }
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
                // fence w, 0 is the hint to wait a moment (Zihintpause).
                R::Fence if i.aux == 0x10 => "__builtin_riscv_pause",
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
                    nvec: 0,
                    nvsig: 0,
                    pruned: false,
                    sig: None,
                    tail: false,
                    target_addr: None,
                    sp_off: None,
                    sp_vk: 0,
                    known: None,
                },
            );
            l.f.syscalls.insert(call);
            l.set(10, call);
        }
        R::Ebreak | R::Unimp => {
            l.intrin_se("__builtin_trap", Ty::Void, &[]);
        }
        R::Csrrw | R::Csrrs | R::Csrrc | R::Csrrwi | R::Csrrsi | R::Csrrci => lift_csr(l, i),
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
            // With a rounding mode of its own the operation is named after it.
            let (name, mode) = match rounding(l, i.rm) {
                Rm::Own(rm) => (format!("__fma_{rm}"), None),
                Rm::Register(m) => (format!("__fma{DYN}"), Some(m)),
                Rm::Default => (format!("fma{fsfx}"), None),
            };
            let name = name.as_str();
            let fma = |l: &mut Lifter, a: V, b: V, c: V| match mode {
                Some(m) => l.intrin(name, fty, &[a, b, c, m]),
                None => l.intrin(name, fty, &[a, b, c]),
            };
            let v = match i.op {
                R::Fmadd => fma(l, a, b, c),
                R::Fmsub => {
                    let nc = l.emit(Op::FNeg, fty, &[c]);
                    fma(l, a, b, nc)
                }
                R::Fnmsub => {
                    let na = l.emit(Op::FNeg, fty, &[a]);
                    fma(l, na, b, c)
                }
                _ => {
                    let r = fma(l, a, b, c);
                    l.emit(Op::FNeg, fty, &[r])
                }
            };
            l.r_fset(i.rd, v);
        }
        R::Fadd | R::Fsub | R::Fmul | R::Fdiv => {
            let a = l.r_fget(i.rs1, fty);
            let b = l.r_fget(i.rs2, fty);
            let (op, what) = match i.op {
                R::Fadd => (Op::FAdd, "add"),
                R::Fsub => (Op::FSub, "sub"),
                R::Fmul => (Op::FMul, "mul"),
                _ => (Op::FDiv, "div"),
            };
            let v = match rounding(l, i.rm) {
                Rm::Own(rm) => l.intrin(&format!("__f{what}_{rm}"), fty, &[a, b]),
                Rm::Register(m) => l.intrin(&format!("__f{what}{DYN}"), fty, &[a, b, m]),
                Rm::Default => l.emit(op, fty, &[a, b]),
            };
            l.r_fset(i.rd, v);
        }
        R::Fsqrt => {
            let a = l.r_fget(i.rs1, fty);
            let v = match rounding(l, i.rm) {
                Rm::Own(rm) => l.intrin(&format!("__fsqrt_{rm}"), fty, &[a]),
                Rm::Register(m) => l.intrin(&format!("__fsqrt{DYN}"), fty, &[a, m]),
                Rm::Default => l.emit(Op::FSqrt, fty, &[a]),
            };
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
                    R::Fsgnj => l.intrin(&format!("copysign{fsfx}"), fty, &[a, b]),
                    R::Fsgnjn => {
                        let nb = l.emit(Op::FNeg, fty, &[b]);
                        l.intrin(&format!("copysign{fsfx}"), fty, &[a, nb])
                    }
                    _ => l.intrin(&format!("__fsgnjx{fsfx}"), fty, &[a, b]),
                };
                l.r_fset(i.rd, v);
            }
        }
        R::Fmin | R::Fmax => {
            let a = l.r_fget(i.rs1, fty);
            let b = l.r_fget(i.rs2, fty);
            let name = format!("{}{fsfx}", if i.op == R::Fmin { "fmin" } else { "fmax" });
            let v = l.intrin(&name, fty, &[a, b]);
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
                // Rounded as the control register says: in a function that sets it,
                // the mode it holds here comes along, to name the conversion by.
                match rounding(l, i.rm) {
                    Rm::Register(m) => l.intrin(&name, ity, &[a, m]),
                    _ => l.intrin(&name, ity, &[a]),
                }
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
            // Every 32-bit integer is a double exactly; any other conversion rounds,
            // and says so when it does not round the way the control register says.
            let exact = fty == Ty::F64 && ity == Ty::I32;
            let v = match static_rm(i.rm) {
                Some(rm) if !exact => {
                    let a = if unsigned { l.zx(a, Ty::I64) } else { l.sx(a, Ty::I64) };
                    l.intrin(&format!("__to_{}_{rm}", ty_word(fty)), fty, &[a])
                }
                _ => l.emit(if unsigned { Op::UToF } else { Op::SToF }, fty, &[a]),
            };
            l.r_fset(i.rd, v);
        }
        R::FcvtFF => {
            let from = if i.wide { Ty::F32 } else { Ty::F64 };
            let a = l.r_fget(i.rs1, from);
            // Widening is exact.
            let v = match static_rm(i.rm) {
                Some(rm) if !i.wide => l.intrin(&format!("__to_float_{rm}"), fty, &[a]),
                _ => l.emit(Op::FConv, fty, &[a]),
            };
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
            let v = l.intrin(&format!("__fclass{fsfx}"), Ty::I64, &[a]);
            l.r_set(i.rd, v);
        }
    }
    Some(None)
}
