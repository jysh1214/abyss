//! Lifting driver shared by both architectures: turns the CFG of decoded instructions
//! into IR blocks with `Get`/`Set` register accesses.

use crate::cfg::{Cfg, End};
use crate::dis::{Dec, Raw, Texter};
use crate::ir::*;
use crate::lift_rvv::{set_typed, typed_value, ARG_REGS, VRET};
use crate::rvvty::{arg_registers, ret_register, rvv_type, RvvTy};
use crate::types::*;
use crate::{Arch, Context};
use std::collections::HashMap;

/// Calling-convention facts the lifter and later passes need.
pub(crate) struct Abi {
    pub sp: u32,
    pub int_args: &'static [u32],
    pub fp_args: &'static [u32],
    pub ret: u32,
    pub fret: u32,
    pub caller_saved: &'static [u32],
    pub caller_saved_fp: &'static [u32],
    pub callee_saved: &'static [u32],
    /// Offset of the CFA from the entry stack pointer.
    pub cfa_off: i64,
    /// Offset from the stack pointer at a call to the first stack argument.
    pub has_flags: bool,
}

const X86_ABI: Abi = Abi {
    sp: 4,
    int_args: &[7, 6, 2, 1, 8, 9],
    fp_args: &[0, 1, 2, 3, 4, 5, 6, 7],
    ret: 0,
    fret: 0,
    caller_saved: &[0, 1, 2, 6, 7, 8, 9, 10, 11],
    caller_saved_fp: &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    callee_saved: &[3, 5, 12, 13, 14, 15],
    cfa_off: 8,
    has_flags: true,
};

const RV_ABI: Abi = Abi {
    sp: 2,
    int_args: &[10, 11, 12, 13, 14, 15, 16, 17],
    fp_args: &[10, 11, 12, 13, 14, 15, 16, 17],
    ret: 10,
    fret: 10,
    caller_saved: &[1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31],
    caller_saved_fp: &[
        0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31,
    ],
    callee_saved: &[8, 9, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27],
    cfa_off: 0,
    has_flags: false,
};

pub(crate) fn abi(arch: Arch) -> &'static Abi {
    match arch {
        Arch::X86_64 => &X86_ABI,
        Arch::Riscv64 => &RV_ABI,
    }
}

pub(crate) const X86_REG_NAMES: [&str; 26] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "fs_base", "gs_base", "k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7",
];

/// Human-readable name of a location (register name or stack slot).
pub(crate) fn loc_name(arch: Arch, f: &Func, loc: u32) -> String {
    if loc < LOC_FREG {
        match arch {
            Arch::X86_64 => X86_REG_NAMES
                .get(loc as usize)
                .copied()
                .unwrap_or("reg?")
                .to_string(),
            Arch::Riscv64 => crate::rv::XNAMES[(loc & 31) as usize].to_string(),
        }
    } else if loc < LOC_XREG {
        match arch {
            Arch::X86_64 => format!("xmm{}", loc - LOC_FREG),
            Arch::Riscv64 => crate::rv::FNAMES[((loc - LOC_FREG) & 31) as usize].to_string(),
        }
    } else if loc < LOC_VL {
        match arch {
            Arch::X86_64 if loc < X86_FSW => format!("st{}", loc - X86_ST0),
            Arch::X86_64 => "x87_status".to_string(),
            Arch::Riscv64 => format!("v{}", loc - LOC_XREG),
        }
    } else if loc == LOC_VL {
        "vl".to_string()
    } else if loc == LOC_VXRM {
        "vxrm".to_string()
    } else if loc == LOC_FRM {
        "frm".to_string()
    } else if loc == LOC_FLAGS {
        "eflags".to_string()
    } else {
        match f.slot_of(loc) {
            Some(s) => slot_name_of(s),
            None => "slot?".to_string(),
        }
    }
}

pub(crate) fn slot_name(off: i64) -> String {
    if off < 0 {
        format!("var_{:x}", -off)
    } else {
        format!("arg_{:x}", off)
    }
}

/// Name of a slot in the part of a RISC-V frame that is laid out in lengths of a
/// vector register: `var_10_2v` is two of them below `var_10`.
pub(crate) fn slot_name_of(s: &Slot) -> String {
    place_name(s.off, s.vk)
}

/// Name of what is at a place in a frame: an offset from the entry stack pointer and
/// (RISC-V) so many lengths of a vector register on top of it.
pub(crate) fn place_name(off: i64, vk: i64) -> String {
    if vk == 0 {
        slot_name(off)
    } else if vk < 0 {
        format!("{}_{}v", slot_name(off), -vk)
    } else {
        format!("{}_up{}v", slot_name(off), vk)
    }
}

/// DWARF register number to location id.
pub(crate) fn dwarf_reg_loc(arch: Arch, r: u16) -> Option<u32> {
    match arch {
        Arch::X86_64 => match r {
            0 => Some(0),
            1 => Some(2),
            2 => Some(1),
            3 => Some(3),
            4 => Some(6),
            5 => Some(7),
            6 => Some(5),
            7 => Some(4),
            8..=15 => Some(r as u32),
            17..=32 => Some(LOC_FREG + (r as u32 - 17)),
            _ => None,
        },
        Arch::Riscv64 => match r {
            0..=31 => Some(r as u32),
            32..=63 => Some(LOC_FREG + (r as u32 - 32)),
            96..=127 => Some(LOC_XREG + (r as u32 - 96)),
            _ => None,
        },
    }
}

/// Machine-level view of a source type: IR type and signedness for scalars.
pub(crate) fn scalar_of(types: &TypeTable, id: TypeId) -> Option<(Ty, bool)> {
    match types.get(types.resolve(id)) {
        Type::Bool => Some((Ty::I8, false)),
        Type::Int { size, signed, .. } => match size {
            1 => Some((Ty::I8, *signed)),
            2 => Some((Ty::I16, *signed)),
            4 => Some((Ty::I32, *signed)),
            8 => Some((Ty::I64, *signed)),
            _ => None,
        },
        Type::Enum { size, .. } => match size {
            1 => Some((Ty::I8, false)),
            2 => Some((Ty::I16, false)),
            4 => Some((Ty::I32, false)),
            8 => Some((Ty::I64, false)),
            _ => None,
        },
        Type::Float { name, size } => match size {
            2 if name == "__bf16" => Some((Ty::BF16, true)),
            2 => Some((Ty::F16, true)),
            4 => Some((Ty::F32, true)),
            8 => Some((Ty::F64, true)),
            _ => None,
        },
        Type::Pointer { .. } => Some((Ty::I64, false)),
        _ => None,
    }
}

/// `long double` as x86-64 has it: returned on the x87 stack, passed in memory.
pub(crate) fn is_x87_type(types: &TypeTable, id: TypeId) -> bool {
    matches!(types.get(types.resolve(id)), Type::Float { size: 16, .. })
}

pub(crate) const HINT_AFTER: u8 = 0;
pub(crate) const HINT_BLOCK: u8 = 1;
pub(crate) const HINT_ENTRY: u8 = 2;

/// Where to re-capture the index value of a resolved jump table on the next lift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Capture {
    pub loc: u32,
    pub addr: u64,
    pub kind: u8,
    pub jump_addr: u64,
}

pub(crate) struct Lifter<'a> {
    pub f: Func,
    pub arch: Arch,
    pub ctx: &'a dyn Context,
    pub types: &'a TypeTable,
    pub cur: B,
    pub addr: u64,
    pub next_addr: u64,
    pub unlifted: usize,
    pub warnings: Vec<String>,
    pub captured: HashMap<u64, V>,
    pub texter: Texter,
    pub x86info: iced_x86::InstructionInfoFactory,
    /// The function touches the x86 mask registers / the x87 stack / RISC-V vector
    /// registers: only then do calls clobber them and returns look at them.
    pub uses_k: bool,
    pub uses_x87: bool,
    pub uses_rvv: bool,
    /// Some RISC-V vector type setting in the function keeps elements of the
    /// destination: every vector result then takes the destination as it was.
    pub rvv_keep: bool,
    /// The RISC-V vector type setting (`vtype`) in force at this instruction, where
    /// every way here agrees on it.
    pub rvv_type: Option<u16>,
    /// A vector instruction was lifted without knowing the type setting, so without
    /// knowing how many registers its operands are.
    pub rvv_blind: bool,
    /// The vector type the function is declared to return (RISC-V).
    pub rvv_ret: Option<RvvTy>,
    /// The type settings `vsetvl` instructions take from a register, by their address,
    /// where the register is known to hold one.
    pub rvv_held: HashMap<u64, u16>,
    /// The function writes the floating-point rounding mode (RISC-V `frm`): then what
    /// rounds by it is told which mode is in force, where that is known.
    pub uses_frm: bool,
    /// Width in bits of the widest x86 vector register the function names (128 when
    /// it names none wider than xmm).
    pub vec_bits: u32,
}

impl<'a> Lifter<'a> {
    /// Run `f`; when it gives up, take back what it emitted.
    pub fn attempt<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        let mark = self.f.blocks[self.cur as usize].insts.len();
        let r = f(self);
        if r.is_none() {
            self.f.blocks[self.cur as usize].insts.truncate(mark);
        }
        r
    }
}

impl<'a> Lifter<'a> {
    pub fn emit(&mut self, op: Op, ty: Ty, args: &[V]) -> V {
        let v = self.f.add(op, ty, args, self.addr);
        self.f.blocks[self.cur as usize].insts.push(v);
        v
    }
    pub fn emit_vec(&mut self, op: Op, ty: Ty, args: Vec<V>) -> V {
        let v = self.f.add_vec(op, ty, args, self.addr);
        self.f.blocks[self.cur as usize].insts.push(v);
        v
    }
    pub fn c(&mut self, ty: Ty, v: u64) -> V {
        self.emit(Op::Const(v & ty.mask()), ty, &[])
    }
    pub fn get(&mut self, loc: u32) -> V {
        let ty = self.f.loc_ty(loc);
        self.emit(Op::Get(loc), ty, &[])
    }
    pub fn set(&mut self, loc: u32, v: V) {
        let ty = self.f.loc_ty(loc);
        self.emit(Op::Set(loc), ty, &[v]);
    }
    pub fn bin(&mut self, op: Op, a: V, b: V) -> V {
        let ty = self.f.ty(a);
        self.emit(op, ty, &[a, b])
    }
    pub fn cmp(&mut self, op: Op, a: V, b: V) -> V {
        self.emit(op, Ty::I1, &[a, b])
    }
    pub fn un(&mut self, op: Op, a: V) -> V {
        let ty = self.f.ty(a);
        self.emit(op, ty, &[a])
    }
    /// Zero-extend / truncate / keep `v` so it has integer type `ty`.
    pub fn zx(&mut self, v: V, ty: Ty) -> V {
        let from = self.f.ty(v);
        if from == ty {
            v
        } else if from.bits() < ty.bits() {
            self.emit(Op::Zext, ty, &[v])
        } else {
            self.emit(Op::Trunc, ty, &[v])
        }
    }
    pub fn sx(&mut self, v: V, ty: Ty) -> V {
        let from = self.f.ty(v);
        if from == ty {
            v
        } else if from.bits() < ty.bits() {
            self.emit(Op::Sext, ty, &[v])
        } else {
            self.emit(Op::Trunc, ty, &[v])
        }
    }
    pub fn load(&mut self, addr: V, ty: Ty) -> V {
        self.emit(Op::Load, ty, &[addr])
    }
    pub fn store(&mut self, addr: V, v: V) {
        self.emit(Op::Store, Ty::Void, &[addr, v]);
    }
    pub fn intrin(&mut self, name: &str, ty: Ty, args: &[V]) -> V {
        let n = self.f.intern(name);
        self.emit_vec(Op::Intrin(n), ty, args.to_vec())
    }
    pub fn intrin_se(&mut self, name: &str, ty: Ty, args: &[V]) -> V {
        let n = self.f.intern(name);
        self.emit_vec(Op::IntrinSE(n), ty, args.to_vec())
    }

    /// Emit a call (or tail call). Returns the call instruction.
    pub fn call(&mut self, target: V, taddr: Option<u64>, tail: bool) -> V {
        let abi = abi(self.arch);
        self.rvv_type = None;
        let sp = self.get(abi.sp);
        let sig = taddr.and_then(|a| self.ctx.signature_at(a));
        let mut args = vec![target, sp];
        for &r in abi.int_args {
            args.push(self.get(r));
        }
        for &r in abi.fp_args {
            args.push(self.get(LOC_FREG + r));
        }
        // Return type.
        let mut ty = Ty::I64;
        let mut known_ret = false;
        let mut ret_signed = false;
        let riscv = self.arch == Arch::Riscv64;
        let mut vret: Option<RvvTy> = None;
        if let Some(s) = &sig {
            if let Some(r) = s.ret {
                match self.types.get(self.types.resolve(r)) {
                    Type::Void => {
                        ty = Ty::Void;
                        known_ret = true;
                    }
                    _ => {
                        if let Some((t, sg)) = scalar_of(self.types, r) {
                            ty = t;
                            ret_signed = sg;
                            known_ret = true;
                        } else if self.arch == Arch::X86_64 && is_x87_type(self.types, r) {
                            ty = Ty::F80;
                            known_ret = true;
                        } else if let (true, Some(vt)) = (riscv, rvv_type(self.types, r)) {
                            ty = Ty::VScal;
                            known_ret = true;
                            vret = Some(vt);
                        }
                    }
                }
            }
        }
        let tname = taddr.and_then(|a| self.ctx.symbol_at(a));
        let known = if sig.is_none() {
            tname.as_ref().and_then(|n| crate::known::lookup(n))
        } else {
            None
        };
        if let Some(kn) = known {
            known_ret = true;
            ty = match kn.ret {
                'v' => Ty::Void,
                'i' => Ty::I32,
                'd' => Ty::F64,
                'f' => Ty::F32,
                _ => Ty::I64,
            };
            ret_signed = true;
        }
        // RISC-V vector arguments. A prototype says which registers hold them: those
        // the calling convention gives values of their types. Without one, every
        // register an argument can be in is a candidate, unless the callee is known to
        // take none.
        let (mut nvec, mut nvsig) = (0u8, 0u8);
        let vmark = taddr.and_then(|a| self.ctx.vector_call_at(a));
        if riscv {
            match &sig {
                Some(s) => {
                    let tys: Vec<RvvTy> = s
                        .params
                        .iter()
                        .filter_map(|(_, t)| t.and_then(|t| rvv_type(self.types, t)))
                        .collect();
                    for (t, r) in tys.iter().zip(arg_registers(&tys)) {
                        if let Some(first) = r {
                            args.push(typed_value(self, first, t));
                            nvsig += 1;
                        }
                    }
                }
                None if self.uses_rvv && known.is_none() && vmark != Some(false) => {
                    for r in ARG_REGS {
                        args.push(self.get(LOC_XREG + r as u32));
                    }
                    nvec = ARG_REGS.len() as u8;
                }
                None => {}
            }
        }
        let call = self.emit_vec(Op::Call, ty, args);
        self.f.calls.insert(
            call,
            CallInfo {
                nint: abi.int_args.len() as u8,
                nfp: abi.fp_args.len() as u8,
                nvec,
                nvsig,
                pruned: false,
                sig,
                tail,
                target_addr: taddr,
                sp_off: None,
                sp_vk: 0,
                known,
            },
        );
        // Results and clobbers.
        for &r in abi.caller_saved {
            if r == abi.ret && ty.is_int() {
                let v = if ty == Ty::I64 {
                    call
                } else if self.arch == Arch::Riscv64 && (ty == Ty::I32 || ret_signed) {
                    self.emit(Op::Sext, Ty::I64, &[call])
                } else {
                    self.emit(Op::Zext, Ty::I64, &[call])
                };
                self.set(r, v);
            } else {
                let c = self.emit(Op::Clobber(r), Ty::I64, &[]);
                self.set(r, c);
            }
        }
        for &r in abi.caller_saved_fp {
            let loc = LOC_FREG + r;
            if r == abi.fret && ty.is_float() {
                let v = self.emit(Op::VecFrom, Ty::Vec, &[call]);
                self.set(loc, v);
            } else if r == abi.fret && !known_ret {
                let v = self.emit(Op::RetF, Ty::Vec, &[call]);
                self.set(loc, v);
            } else {
                let c = self.emit(Op::Clobber(loc), Ty::Vec, &[]);
                self.set(loc, c);
            }
        }
        if abi.has_flags {
            let c = self.emit(Op::Clobber(LOC_FLAGS), Ty::Flags, &[]);
            self.set(LOC_FLAGS, c);
        }
        if self.uses_k {
            for loc in X86_K0..X86_K0 + 8 {
                let c = self.emit(Op::Clobber(loc), Ty::I64, &[]);
                self.set(loc, c);
            }
        }
        if self.uses_x87 {
            // The callee leaves the x87 stack empty, or with its `long double`
            // result on top.
            let top = if ty == Ty::F80 {
                call
            } else if !known_ret {
                self.emit(Op::RetF, Ty::F80, &[call])
            } else {
                self.emit(Op::Clobber(X86_ST0), Ty::F80, &[])
            };
            self.set(X86_ST0, top);
            for loc in X86_ST0 + 1..=X86_FSW {
                let lty = self.f.loc_ty(loc);
                let c = self.emit(Op::Clobber(loc), lty, &[]);
                self.set(loc, c);
            }
        }
        if self.uses_frm {
            // The callee may have set another rounding mode.
            let c = self.emit(Op::Clobber(LOC_FRM), Ty::I64, &[]);
            self.set(LOC_FRM, c);
        }
        if self.uses_rvv {
            for loc in (LOC_XREG..=LOC_VL).chain([LOC_VXRM]) {
                let lty = self.f.loc_ty(loc);
                let c = self.emit(Op::Clobber(loc), lty, &[]);
                self.set(loc, c);
            }
            // A vector result: where the prototype's type is returned, or, without
            // a prototype, in whichever of the two registers the code then reads.
            match vret {
                Some(t) => set_typed(self, ret_register(&t), &t, call),
                None if !known_ret && vmark != Some(false) => {
                    for r in [8u32, 0] {
                        let v = self.emit(Op::RetF, Ty::VScal, &[call]);
                        self.set(LOC_XREG + r, v);
                    }
                }
                None => {}
            }
        }
        call
    }

    pub fn ret_term(&mut self) -> Term {
        let abi = abi(self.arch);
        let a = self.get(abi.ret);
        let b = self.get(LOC_FREG + abi.fret);
        let c = if self.uses_x87 {
            self.get(X86_ST0)
        } else if self.arch == Arch::Riscv64 && self.uses_rvv {
            // A vector is returned like a first argument of its type. Without a
            // declared type both registers it can be in are offered.
            match self.rvv_ret {
                Some(t) => typed_value(self, ret_register(&t), &t),
                None => {
                    let data = self.get(LOC_XREG + 8);
                    let mask = self.get(LOC_XREG);
                    self.intrin(VRET, Ty::VScal, &[data, mask])
                }
            }
        } else {
            NOV
        };
        Term::Ret(a, b, c)
    }

    /// Unlifted instruction with explicit register inputs / outputs.
    pub fn asm(&mut self, text: &str, reads: &[u32], writes: &[u32], clobber_flags: bool) {
        let mut args = Vec::with_capacity(reads.len());
        for &r in reads {
            args.push(self.get(r));
        }
        let t = self.f.strs.len() as u32;
        self.f.strs.push(text.to_string());
        let a = self.emit_vec(Op::Asm(t), Ty::Void, args);
        self.f.asm_ins.insert(a, reads.to_vec());
        for &w in writes {
            let ty = self.f.loc_ty(w);
            let o = self.emit(Op::AsmOut(w), ty, &[a]);
            self.set(w, o);
        }
        if clobber_flags {
            let c = self.emit(Op::Clobber(LOC_FLAGS), Ty::Flags, &[]);
            self.set(LOC_FLAGS, c);
        }
        self.unlifted += 1;
    }
}

pub(crate) struct LiftInput<'a> {
    pub arch: Arch,
    pub code: &'a [u8],
    pub base: u64,
    pub decs: &'a [Dec],
    pub cfg: &'a Cfg,
    pub info: Option<&'a FunctionInfo>,
    pub types: &'a TypeTable,
    pub ctx: &'a dyn Context,
    pub captures: &'a [Capture],
}

pub(crate) struct Lifted {
    pub f: Func,
    pub unlifted: usize,
    pub warnings: Vec<String>,
}

pub(crate) fn lift(inp: &LiftInput) -> Lifted {
    let mut f = Func {
        riscv: inp.arch == Arch::Riscv64,
        ..Func::default()
    };
    let (mut uses_k, mut uses_x87, mut uses_rvv) = (false, false, false);
    let mut uses_frm = false;
    let mut vec_bits = 128;
    let mut rvv = crate::lift_rvv::Scan::default();
    for d in inp.decs {
        match &d.raw {
            Raw::Rv(ins) if crate::lift_rv::writes_frm(ins) => uses_frm = true,
            Raw::X86(ins) => {
                let (k, x87, bits) = crate::lift_x86::scan(ins);
                uses_k |= k;
                uses_x87 |= x87;
                vec_bits = vec_bits.max(bits);
            }
            Raw::Rv(ins) if ins.op.is_vector() => {
                uses_rvv = true;
                rvv.add(ins);
            }
            _ => {}
        }
    }
    // A function declared to return `long double` returns it on the x87 stack even
    // when all it does is pass on what another function returned.
    if inp.arch == Arch::X86_64 {
        if let Some(r) = inp.info.and_then(|i| i.ret) {
            uses_x87 |= is_x87_type(inp.types, r);
        }
    }
    // RISC-V: a function that takes or returns vectors has to do with the vector
    // registers even when no instruction of its own names one (it may only pass them
    // on).
    let riscv = inp.arch == Arch::Riscv64;
    let vkinds: Vec<Option<RvvTy>> = match inp.info {
        Some(info) if riscv => info
            .params
            .iter()
            .map(|p| p.ty.and_then(|t| rvv_type(inp.types, t)))
            .collect(),
        _ => Vec::new(),
    };
    let rvv_ret = inp
        .info
        .filter(|_| riscv)
        .and_then(|i| i.ret)
        .and_then(|r| rvv_type(inp.types, r));
    if riscv
        && (rvv_ret.is_some()
            || vkinds.iter().any(|k| k.is_some())
            || (inp.info.is_none() && inp.ctx.vector_call_at(inp.base) == Some(true)))
    {
        uses_rvv = true;
    }
    f.vec_bits = vec_bits;
    // Block 0 is a synthetic entry so the real first block may have predecessors.
    let entry_addr = inp.base;
    f.blocks.push(BlockData {
        start: entry_addr,
        end: entry_addr,
        insts: Vec::new(),
        term: Term::Jump(1),
        term_addr: entry_addr,
        preds: Vec::new(),
    });
    for b in &inp.cfg.blocks {
        f.blocks.push(BlockData {
            start: b.start,
            end: b.end,
            insts: Vec::new(),
            term: Term::None,
            term_addr: if b.count > 0 {
                inp.decs[b.first + b.count - 1].addr
            } else {
                b.start
            },
            preds: Vec::new(),
        });
    }
    let mut l = Lifter {
        f,
        arch: inp.arch,
        ctx: inp.ctx,
        types: inp.types,
        cur: 0,
        addr: entry_addr,
        next_addr: entry_addr,
        unlifted: 0,
        warnings: Vec::new(),
        captured: HashMap::new(),
        texter: Texter::new(),
        x86info: iced_x86::InstructionInfoFactory::new(),
        uses_k,
        uses_x87,
        uses_rvv,
        rvv_keep: rvv.keep,
        rvv_type: None,
        rvv_blind: false,
        rvv_ret,
        rvv_held: HashMap::new(),
        uses_frm,
        vec_bits,
    };
    let rvv_types = if uses_rvv {
        let (at, held) = crate::lift_rvv::types_at_blocks(inp.decs, inp.cfg);
        l.rvv_held = held;
        at
    } else {
        Vec::new()
    };

    if inp.cfg.blocks.is_empty() {
        l.f.blocks[0].term = Term::Trap;
        return Lifted {
            f: l.f,
            unlifted: 0,
            warnings: l.warnings,
        };
    }
    // Bind declared parameters to the ABI's argument registers.
    if let Some(info) = inp.info {
        let abi = abi(inp.arch);
        // RISC-V vector parameters have registers of their own.
        let vtys: Vec<RvvTy> = vkinds.iter().flatten().copied().collect();
        let mut vregs = arg_registers(&vtys).into_iter();
        let (mut ni, mut nf) = (0usize, 0usize);
        for (pi, p) in info.params.iter().enumerate() {
            let Some(tid) = p.ty else { break };
            if let Some(vt) = vkinds.get(pi).copied().flatten() {
                match vregs.next().flatten() {
                    Some(first) => {
                        let pv = l.emit(Op::Param(pi as u16), Ty::VScal, &[]);
                        set_typed(&mut l, first, &vt, pv);
                        l.f.param_home.push((pi as u16, LOC_XREG + first as u32));
                    }
                    None => {
                        // No registers were left for it: an integer register has
                        // its address.
                        if ni >= abi.int_args.len() {
                            break;
                        }
                        let loc = abi.int_args[ni];
                        ni += 1;
                        let pv = l.emit(Op::Param(pi as u16), Ty::I64, &[]);
                        l.set(loc, pv);
                        l.f.param_home.push((pi as u16, loc));
                    }
                }
                continue;
            }
            let Some((ty, signed)) = scalar_of(inp.types, tid) else {
                break;
            };
            if ty.is_float() {
                if nf >= abi.fp_args.len() {
                    break;
                }
                let loc = LOC_FREG + abi.fp_args[nf];
                nf += 1;
                let pv = l.emit(Op::Param(pi as u16), ty, &[]);
                let w = l.emit(Op::VecFrom, Ty::Vec, &[pv]);
                l.set(loc, w);
                l.f.param_home.push((pi as u16, loc));
            } else {
                if ni >= abi.int_args.len() {
                    break;
                }
                let loc = abi.int_args[ni];
                ni += 1;
                let pv = l.emit(Op::Param(pi as u16), ty, &[]);
                let w = if ty == Ty::I64 {
                    pv
                } else if inp.arch == Arch::Riscv64 && (ty == Ty::I32 || signed) {
                    l.emit(Op::Sext, Ty::I64, &[pv])
                } else {
                    l.emit(Op::Zext, Ty::I64, &[pv])
                };
                l.set(loc, w);
                l.f.param_home.push((pi as u16, loc));
            }
        }
    }
    let do_captures = |l: &mut Lifter, addr: u64, kind: u8| {
        for c in inp.captures {
            if c.addr == addr && c.kind == kind {
                let v = l.get(c.loc);
                l.captured.insert(c.jump_addr, v);
            }
        }
    };
    do_captures(&mut l, inp.base, HINT_ENTRY);
    for (bi, cb) in inp.cfg.blocks.iter().enumerate() {
        let b = (bi + 1) as B;
        l.cur = b;
        l.addr = cb.start;
        l.rvv_type = rvv_types.get(bi).copied().flatten();
        if cb.count > 0 {
            do_captures(&mut l, cb.start, HINT_BLOCK);
        }
        let mut ctl: Option<V> = None;
        for d in &inp.decs[cb.first..cb.first + cb.count] {
            l.addr = d.addr;
            l.next_addr = d.end();
            let mark = l.f.blocks[b as usize].insts.len();
            let r = match &d.raw {
                Raw::X86(ins) => crate::lift_x86::lift_insn(&mut l, ins, d),
                Raw::Rv(ins) => crate::lift_rv::lift_insn(&mut l, ins, d),
                Raw::Bad => None,
            };
            match r {
                Some(c) => ctl = c,
                None => {
                    // No semantics: roll back whatever was emitted and keep the text.
                    l.f.blocks[b as usize].insts.truncate(mark);
                    let text = l.texter.text(d, inp.code, inp.base);
                    match &d.raw {
                        Raw::X86(ins) => crate::lift_x86::lift_asm(&mut l, ins, &text),
                        _ => l.asm(&text, &[], &[], false),
                    }
                    ctl = None;
                }
            }
            do_captures(&mut l, d.addr, HINT_AFTER);
        }
        let to = |t: usize| (t + 1) as B;
        let term = match &cb.kind {
            End::Fall(t) | End::Jump(t) => Term::Jump(to(*t)),
            End::Cond(t, fl) => match ctl {
                Some(c) => Term::Cond(c, to(*t), to(*fl)),
                None => {
                    // The branch instruction itself could not be lifted.
                    let c = l.emit(Op::Undef, Ty::I1, &[]);
                    l.warnings.push(format!(
                        "conditional branch at {:#x} has an unmodelled condition",
                        l.addr
                    ));
                    Term::Cond(c, to(*t), to(*fl))
                }
            },
            End::Switch(ts) => {
                let ja = l.addr;
                match l.captured.get(&ja).copied() {
                    Some(idx) => Term::Switch {
                        idx,
                        cases: ts
                            .iter()
                            .enumerate()
                            .map(|(i, t)| (i as u64, to(*t)))
                            .collect(),
                        default: None,
                    },
                    None => {
                        let t = ctl.unwrap_or_else(|| l.emit(Op::Undef, Ty::I64, &[]));
                        Term::IndJump(t)
                    }
                }
            }
            End::TailCall(t) => {
                let tv = l.emit(Op::Addr(*t), Ty::I64, &[]);
                l.call(tv, Some(*t), true);
                l.ret_term()
            }
            End::IndJump => {
                let t = ctl.unwrap_or_else(|| l.emit(Op::Undef, Ty::I64, &[]));
                l.call(t, None, true);
                l.ret_term()
            }
            End::Ret => l.ret_term(),
            End::Trap | End::NoRetCall => Term::Trap,
            End::FallOff => {
                l.warnings.push(format!(
                    "control falls off the end of the function after {:#x}",
                    cb.end
                ));
                Term::Trap
            }
            End::BadTarget(t) => {
                l.warnings.push(format!(
                    "branch into the middle of an instruction at {t:#x}"
                ));
                let tv = l.emit(Op::Addr(*t), Ty::I64, &[]);
                Term::IndJump(tv)
            }
        };
        l.f.blocks[b as usize].term = term;
    }
    l.f.recompute_preds();
    if l.rvv_blind {
        if let Some((a, b)) = rvv.overlap() {
            l.warnings.push(format!(
                "the vector type setting is not known everywhere, and v{a} and v{b} can be one register group: an instruction on the group is shown as working on v{a} alone there"
            ));
        }
    }
    Lifted {
        f: l.f,
        unlifted: l.unlifted,
        warnings: l.warnings,
    }
}
