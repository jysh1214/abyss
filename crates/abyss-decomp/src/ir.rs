//! Intermediate representation: a flat list of value-defining instructions grouped into
//! basic blocks. Before SSA construction registers are accessed through `Get`/`Set`
//! pseudo-instructions on dense location ids; afterwards every instruction id is an SSA
//! value.

/// Value id = index into `Func::insts`.
pub type V = u32;
/// Block id = index into `Func::blocks`.
pub type B = u32;
pub const NOV: V = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Ty {
    Void,
    I1,
    I8,
    I16,
    I32,
    I64,
    /// Half precision (`_Float16`).
    F16,
    /// The other sixteen-bit float format (`__bf16`): the upper half of a single.
    BF16,
    F32,
    F64,
    /// x87 extended precision (`long double` on x86-64; ten bytes in memory).
    F80,
    /// Opaque content of a vector/float register (or a 16-byte memory operand).
    Vec,
    /// The same, 256 and 512 bits wide (ymm / zmm).
    V256,
    V512,
    /// Content of a RISC-V vector register: as long as the machine's vectors are.
    VScal,
    /// x86 condition codes as left by one instruction.
    Flags,
}

impl Ty {
    pub fn bits(self) -> u32 {
        match self {
            Ty::Void | Ty::Flags => 0,
            Ty::I1 => 1,
            Ty::I8 => 8,
            Ty::I16 | Ty::F16 | Ty::BF16 => 16,
            Ty::I32 | Ty::F32 => 32,
            Ty::I64 | Ty::F64 => 64,
            Ty::F80 => 80,
            Ty::Vec | Ty::VScal => 128,
            Ty::V256 => 256,
            Ty::V512 => 512,
        }
    }
    pub fn bytes(self) -> u64 {
        match self {
            Ty::I1 => 1,
            _ => (self.bits() / 8) as u64,
        }
    }
    /// The vector type `bits` wide.
    pub fn vec(bits: u32) -> Ty {
        match bits {
            512 => Ty::V512,
            256 => Ty::V256,
            _ => Ty::Vec,
        }
    }
    pub fn is_vec(self) -> bool {
        matches!(self, Ty::Vec | Ty::V256 | Ty::V512 | Ty::VScal)
    }
    pub fn int(bits: u32) -> Ty {
        match bits {
            1 => Ty::I1,
            8 => Ty::I8,
            16 => Ty::I16,
            32 => Ty::I32,
            _ => Ty::I64,
        }
    }
    pub fn is_int(self) -> bool {
        matches!(self, Ty::I1 | Ty::I8 | Ty::I16 | Ty::I32 | Ty::I64)
    }
    pub fn is_float(self) -> bool {
        matches!(self, Ty::F16 | Ty::BF16 | Ty::F32 | Ty::F64)
    }
    pub fn mask(self) -> u64 {
        match self.bits() {
            0 => 0,
            b if b >= 64 => u64::MAX,
            b => (1u64 << b) - 1,
        }
    }
}

/// Sign-extend the low `bits` of `v`.
pub fn sext(v: u64, bits: u32) -> i64 {
    if bits == 0 || bits >= 64 {
        return v as i64;
    }
    let sh = 64 - bits;
    ((v << sh) as i64) >> sh
}

// Dense location ids.
/// Integer registers: 0..32 (x86 uses 0..16 in iced order, plus 16 = fs base, 17 = gs
/// base, 18..26 = the mask registers k0..k7).
pub const LOC_FREG: u32 = 32;
/// Further registers, 32 of them. x86: the x87 stack st(0)..st(7) as it stands at each
/// instruction, then the x87 status word. RISC-V: the vector registers v0..v31.
pub const LOC_XREG: u32 = 64;
/// RISC-V `vl`, the number of elements vector instructions work on.
pub const LOC_VL: u32 = 96;
/// x86 flags.
pub const LOC_FLAGS: u32 = 97;
/// RISC-V `vxrm`, the rounding mode of the fixed-point vector instructions. Like `vl`
/// it is not kept across calls, so a function sets it before it uses it.
pub const LOC_VXRM: u32 = 98;
/// RISC-V `frm`, the rounding mode floating-point instructions use when they name
/// none of their own, as far as the function itself sets it.
pub const LOC_FRM: u32 = 99;
/// First stack slot location; index into `Func::slots` is `loc - LOC_SLOT`.
pub const LOC_SLOT: u32 = 100;

pub const X86_FS: u32 = 16;
pub const X86_GS: u32 = 17;
/// k0; k1..k7 follow.
pub const X86_K0: u32 = 18;
/// st(0); st(1)..st(7) follow.
pub const X86_ST0: u32 = LOC_XREG;
/// The x87 status word (condition codes C0..C3 of the last comparison).
pub const X86_FSW: u32 = LOC_XREG + 8;

/// A vector or scalar floating-point register of either architecture (xmm, f).
pub fn is_freg(loc: u32) -> bool {
    (LOC_FREG..LOC_XREG).contains(&loc)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FlagKind {
    /// cmp/sub: flags of `a - b`.
    Sub,
    /// add: flags of `a + b`.
    Add,
    /// and/or/xor/test: `a` is the result; CF = OF = 0.
    Logic,
    /// Only ZF and SF are meaningful, from result `a`.
    Result,
    /// ucomis/comis on floats `a`, `b`.
    FCmp,
    /// bt a, b: CF = bit b of a.
    Bt,
    /// inc/dec: like Add/Sub with 1 but CF is not defined by this instruction.
    Inc,
    Dec,
    /// ZF = `a`, CF = `b`, both conditions (I1); SF = OF = 0. What the tests that
    /// compare whole registers leave: kortest, ktest, ptest, xtest.
    ZfCf,
    /// The same, but nothing is known about the other flags.
    ZfCfOnly,
    /// Flags we do not model (mul overflow and friends); operands kept for printing.
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Cc {
    O,
    No,
    B,
    Ae,
    E,
    Ne,
    Be,
    A,
    S,
    Ns,
    P,
    Np,
    L,
    Ge,
    Le,
    G,
}

impl Cc {
    pub fn name(self) -> &'static str {
        match self {
            Cc::O => "o",
            Cc::No => "no",
            Cc::B => "b",
            Cc::Ae => "ae",
            Cc::E => "e",
            Cc::Ne => "ne",
            Cc::Be => "be",
            Cc::A => "a",
            Cc::S => "s",
            Cc::Ns => "ns",
            Cc::P => "p",
            Cc::Np => "np",
            Cc::L => "l",
            Cc::Ge => "ge",
            Cc::Le => "le",
            Cc::G => "g",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Op {
    /// Deleted instruction.
    Nop,
    Const(u64),
    /// Constant known to be an address (pc-relative materialisation).
    Addr(u64),
    /// Value of a location at function entry.
    Init(u32),
    /// Declared parameter `idx` (from debug info), of the instruction's type.
    Param(u16),
    /// Whatever a call left in a caller-saved location.
    Clobber(u32),
    Undef,
    Get(u32),
    /// args[0] = value
    Set(u32),
    Phi,
    /// Out-of-SSA copy.
    Copy,
    Add,
    Sub,
    Mul,
    UDiv,
    SDiv,
    URem,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
    Rotl,
    Rotr,
    /// High half of the signed / unsigned / signed*unsigned product.
    MulHS,
    MulHU,
    MulHSU,
    Neg,
    Not,
    Eq,
    Ne,
    Slt,
    Sle,
    Ult,
    Ule,
    Zext,
    Sext,
    Trunc,
    /// [base, v]: `base` with its low `bits(v)` bits replaced by `v`.
    InsLow,
    /// [cond, a, b]
    Select,
    FAdd,
    FSub,
    FMul,
    FDiv,
    FSqrt,
    FNeg,
    FAbs,
    /// Ordered comparisons (false when either operand is NaN).
    FEq,
    FLt,
    FLe,
    /// Ordered and not equal.
    FOne,
    /// Unordered (either operand is NaN).
    FUno,
    /// Signed / unsigned integer to float of the instruction's type.
    SToF,
    UToF,
    /// Float to signed / unsigned integer, truncating.
    FToS,
    FToU,
    /// Float to float of the instruction's type.
    FConv,
    /// Same-size reinterpretation between integer and float.
    Bitcast,
    /// Scalar into a vector register (upper part unspecified).
    VecFrom,
    /// Low scalar of a vector register, as the instruction's type.
    VecTo,
    /// [addr]
    Load,
    /// [addr, value]
    Store,
    /// Entry stack pointer plus offset.
    StackAddr(i64),
    /// RISC-V: entry stack pointer plus offset plus a multiple (not zero) of the
    /// length of a vector register in bytes: a place in the part of a frame that
    /// holds vectors.
    VStackAddr(i32, i32),
    Flags(FlagKind),
    /// [flags] -> I1
    Cond(Cc),
    /// [target, sp, candidates...]; details in `Func::calls`.
    Call,
    /// [call] -> content of the float return register after the call.
    RetF,
    /// Pure operation known only by name (`Func::strs` index).
    Intrin(u32),
    /// Side-effecting operation known only by name.
    IntrinSE(u32),
    /// Unlifted instruction (`Func::strs` index of its text); args are the values of the
    /// registers it reads, named in `Func::asm_ins`.
    Asm(u32),
    /// [asm] -> value the unlifted instruction left in a location.
    AsmOut(u32),
    // ---- only inside expression trees (after out-of-SSA) ----
    Var(u32),
    LAnd,
    LOr,
    LNot,
    /// `v = e` as an expression: assigns the variable and has the assigned value.
    SetVar(u32),
    /// `e1, e2, ..., en`: evaluated in order, the value is that of the last. With
    /// `Set` this puts the statements in front of a test into the test:
    /// `a || (v = f(x), v == 0)`.
    Seq,
}

impl Op {
    /// True for instructions that must stay even when their value is unused.
    pub fn has_side_effect(self) -> bool {
        matches!(
            self,
            Op::Store | Op::Call | Op::IntrinSE(_) | Op::Asm(_) | Op::Set(_)
        )
    }
    pub fn is_commutative(self) -> bool {
        matches!(
            self,
            Op::Add | Op::Mul | Op::And | Op::Or | Op::Xor | Op::Eq | Op::Ne | Op::FAdd | Op::FMul
        )
    }
}

/// Argument list with three inline slots; calls, phis and asm spill to the heap.
#[derive(Clone, Debug, Default)]
pub struct Args {
    inl: [V; 3],
    n: u8,
    many: Option<Box<Vec<V>>>,
}

impl Args {
    pub fn new(a: &[V]) -> Args {
        if a.len() <= 3 {
            let mut inl = [NOV; 3];
            inl[..a.len()].copy_from_slice(a);
            Args {
                inl,
                n: a.len() as u8,
                many: None,
            }
        } else {
            Args {
                inl: [NOV; 3],
                n: 0,
                many: Some(Box::new(a.to_vec())),
            }
        }
    }
    pub fn from_vec(a: Vec<V>) -> Args {
        if a.len() <= 3 {
            Args::new(&a)
        } else {
            Args {
                inl: [NOV; 3],
                n: 0,
                many: Some(Box::new(a)),
            }
        }
    }
    pub fn as_slice(&self) -> &[V] {
        match &self.many {
            Some(v) => v,
            None => &self.inl[..self.n as usize],
        }
    }
    pub fn as_mut_slice(&mut self) -> &mut [V] {
        match &mut self.many {
            Some(v) => v,
            None => &mut self.inl[..self.n as usize],
        }
    }
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }
}

#[derive(Clone, Debug)]
pub struct Inst {
    pub op: Op,
    pub ty: Ty,
    pub args: Args,
    /// Address of the machine instruction this came from (0 for synthetic values).
    pub addr: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Term {
    /// Not yet set (only while lifting).
    None,
    Jump(B),
    /// Condition, taken target, fall-through target.
    Cond(V, B, B),
    Switch {
        idx: V,
        cases: Vec<(u64, B)>,
        default: Option<B>,
    },
    /// Return; candidates for the integer, float and x87 return values (NOV when
    /// none). After return analysis only the first is set: the value returned.
    Ret(V, V, V),
    /// Jump through a computed address we could not resolve.
    IndJump(V),
    /// Execution does not continue (trap, call to a noreturn function, bad target).
    Trap,
}

#[derive(Clone, Debug)]
pub struct BlockData {
    pub start: u64,
    pub end: u64,
    pub insts: Vec<V>,
    pub term: Term,
    /// Address of the instruction that ends the block.
    pub term_addr: u64,
    pub preds: Vec<B>,
}

impl BlockData {
    pub fn succs(&self) -> Vec<B> {
        match &self.term {
            Term::Jump(b) => vec![*b],
            Term::Cond(_, t, f) => {
                if t == f {
                    vec![*t]
                } else {
                    vec![*t, *f]
                }
            }
            Term::Switch { cases, default, .. } => {
                let mut v: Vec<B> = Vec::new();
                for (_, b) in cases {
                    if !v.contains(b) {
                        v.push(*b);
                    }
                }
                if let Some(d) = default {
                    if !v.contains(d) {
                        v.push(*d);
                    }
                }
                v
            }
            _ => Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Offset from the entry stack pointer.
    pub off: i64,
    /// Bytes; for a slot that holds a RISC-V vector, registers.
    pub size: u8,
    pub ty: Ty,
    /// RISC-V: how many lengths of a vector register the slot is further up (down,
    /// when negative) from `off`. Zero in a frame without vectors.
    pub vk: i64,
}

/// Side information about one `Op::Call`.
#[derive(Clone, Debug, Default)]
pub struct CallInfo {
    /// Number of integer / float register candidates following [target, sp].
    pub nint: u8,
    pub nfp: u8,
    /// RISC-V, after those: the vector registers an argument could be in, when the
    /// callee has no prototype (one for each of `lift_rvv::ARG_REGS`); then the vector
    /// arguments a prototype names, in its order.
    pub nvec: u8,
    pub nvsig: u8,
    /// Arguments have been pruned to the real argument list (args = [target, a0, a1..]).
    pub pruned: bool,
    pub sig: Option<crate::Signature>,
    /// The call is a tail call (jump); its result is returned.
    pub tail: bool,
    pub target_addr: Option<u64>,
    /// Entry-relative stack pointer at the call, when known.
    pub sp_off: Option<i64>,
    /// RISC-V: the lengths of a vector register on top of that, in a frame that has
    /// vectors in it.
    pub sp_vk: i64,
    /// Prototype from the built-in table of C library functions.
    pub known: Option<crate::known::Known>,
}

#[derive(Clone, Debug, Default)]
pub struct Func {
    pub insts: Vec<Inst>,
    pub blocks: Vec<BlockData>,
    /// Forwarding table for replaced values (`fwd[v] == v` when live).
    pub fwd: Vec<V>,
    pub slots: Vec<Slot>,
    pub strs: Vec<String>,
    pub calls: std::collections::HashMap<V, CallInfo>,
    /// Calls that are really system calls (printed as `syscall(nr, ...)`).
    pub syscalls: std::collections::HashSet<V>,
    /// For each `Asm` instruction: names of the registers its args correspond to.
    pub asm_ins: std::collections::HashMap<V, Vec<u32>>,
    /// (value, location, address, kind): the value lives in the location from just
    /// after the instruction at `address` (kind 0), from the start of the block at
    /// `address` (kind 1) or from function entry (kind 2). Used for naming.
    pub hints: Vec<(V, u32, u64, u8)>,
    /// Declared parameters bound to ABI registers at entry: (param index, location).
    pub param_home: Vec<(u16, u32)>,
    /// The code is RISC-V: decides what the locations from `LOC_XREG` on hold.
    pub riscv: bool,
    /// RISC-V: the vector type of a value, as the instruction that makes it says (and,
    /// after `rvvty::infer_types`, as the instructions that take it say).
    pub vec_ty: std::collections::HashMap<V, crate::rvvty::RvvTy>,
    /// RISC-V: (instruction, operand, type): the type an instruction takes one of its
    /// operands as.
    pub vec_uses: Vec<(V, u8, crate::rvvty::RvvTy)>,
    /// RISC-V: values made by instructions that only move elements about.
    pub vec_moved: std::collections::HashSet<V>,
    /// RISC-V: values made by instructions that compute the same bits of signed and of
    /// unsigned elements.
    pub vec_free: std::collections::HashSet<V>,
    /// RISC-V: fixed-point instructions that round nothing (a shift by zero) and so
    /// have no rounding mode among their operands.
    pub vec_unrounded: std::collections::HashSet<V>,
    /// Width in bits of the widest x86 vector register the function names.
    pub vec_bits: u32,
    /// Reverse post-order of reachable blocks, and each block's index in it.
    pub rpo: Vec<B>,
    pub idom: Vec<B>,
}

impl Func {
    pub fn add(&mut self, op: Op, ty: Ty, args: &[V], addr: u64) -> V {
        let id = self.insts.len() as V;
        self.insts.push(Inst {
            op,
            ty,
            args: Args::new(args),
            addr,
        });
        self.fwd.push(id);
        id
    }
    pub fn add_vec(&mut self, op: Op, ty: Ty, args: Vec<V>, addr: u64) -> V {
        let id = self.insts.len() as V;
        self.insts.push(Inst {
            op,
            ty,
            args: Args::from_vec(args),
            addr,
        });
        self.fwd.push(id);
        id
    }
    pub fn intern(&mut self, s: &str) -> u32 {
        if let Some(i) = self.strs.iter().position(|x| x == s) {
            return i as u32;
        }
        self.strs.push(s.to_string());
        (self.strs.len() - 1) as u32
    }
    /// Follow the forwarding chain (with path compression).
    pub fn res(&mut self, v: V) -> V {
        if v == NOV {
            return v;
        }
        let mut r = v;
        let mut n = 0;
        while self.fwd[r as usize] != r && n < 1_000_000 {
            r = self.fwd[r as usize];
            n += 1;
        }
        let mut c = v;
        while self.fwd[c as usize] != r && c != r {
            let nx = self.fwd[c as usize];
            self.fwd[c as usize] = r;
            c = nx;
        }
        r
    }
    pub fn res_ro(&self, v: V) -> V {
        if v == NOV {
            return v;
        }
        let mut r = v;
        let mut n = 0;
        while self.fwd[r as usize] != r && n < 1_000_000 {
            r = self.fwd[r as usize];
            n += 1;
        }
        r
    }
    pub fn op(&self, v: V) -> Op {
        self.insts[v as usize].op
    }
    pub fn ty(&self, v: V) -> Ty {
        self.insts[v as usize].ty
    }
    pub fn args(&self, v: V) -> &[V] {
        self.insts[v as usize].args.as_slice()
    }
    pub fn arg(&self, v: V, i: usize) -> V {
        self.insts[v as usize].args.as_slice()[i]
    }
    /// Constant value (plain or address).
    pub fn cst(&self, v: V) -> Option<u64> {
        match self.insts[v as usize].op {
            Op::Const(c) | Op::Addr(c) => Some(c),
            _ => None,
        }
    }
    pub fn replace(&mut self, v: V, with: V) {
        if v != with {
            self.fwd[v as usize] = with;
        }
    }
    pub fn slot_of(&self, loc: u32) -> Option<&Slot> {
        loc.checked_sub(LOC_SLOT)
            .and_then(|i| self.slots.get(i as usize))
    }
    pub fn loc_ty(&self, loc: u32) -> Ty {
        if loc < LOC_FREG {
            Ty::I64
        } else if loc < LOC_XREG {
            Ty::Vec
        } else if loc < LOC_VL {
            if self.riscv {
                Ty::VScal
            } else if loc < X86_FSW {
                Ty::F80
            } else {
                Ty::I16
            }
        } else if loc == LOC_VL || loc == LOC_VXRM || loc == LOC_FRM {
            Ty::I64
        } else if loc == LOC_FLAGS {
            Ty::Flags
        } else {
            self.slot_of(loc).map(|s| s.ty).unwrap_or(Ty::I64)
        }
    }
    pub fn nlocs(&self) -> usize {
        LOC_SLOT as usize + self.slots.len()
    }

    /// Rewrite every operand through the forwarding table and drop forwarded / deleted
    /// instructions from the block lists.
    pub fn compact(&mut self) {
        for bi in 0..self.blocks.len() {
            let list = std::mem::take(&mut self.blocks[bi].insts);
            let mut out = Vec::with_capacity(list.len());
            for v in list {
                if self.fwd[v as usize] != v || self.insts[v as usize].op == Op::Nop {
                    continue;
                }
                let n = self.insts[v as usize].args.len();
                for k in 0..n {
                    let a = self.insts[v as usize].args.as_slice()[k];
                    let r = self.res(a);
                    self.insts[v as usize].args.as_mut_slice()[k] = r;
                }
                out.push(v);
            }
            self.blocks[bi].insts = out;
            let mut term = std::mem::replace(&mut self.blocks[bi].term, Term::None);
            match &mut term {
                Term::Cond(c, _, _) => *c = self.res(*c),
                Term::Switch { idx, .. } => *idx = self.res(*idx),
                Term::Ret(a, b, c) => {
                    *a = self.res(*a);
                    *b = self.res(*b);
                    *c = self.res(*c);
                }
                Term::IndJump(t) => *t = self.res(*t),
                _ => {}
            }
            self.blocks[bi].term = term;
        }
    }

    /// Values used by a terminator.
    pub fn term_uses(&self, b: B) -> Vec<V> {
        match &self.blocks[b as usize].term {
            Term::Cond(c, _, _) => vec![*c],
            Term::Switch { idx, .. } => vec![*idx],
            Term::Ret(a, bv, c) => [*a, *bv, *c]
                .iter()
                .copied()
                .filter(|v| *v != NOV)
                .collect(),
            Term::IndJump(t) => vec![*t],
            _ => Vec::new(),
        }
    }

    pub fn recompute_preds(&mut self) {
        for b in self.blocks.iter_mut() {
            b.preds.clear();
        }
        for bi in 0..self.blocks.len() {
            for s in self.blocks[bi].succs() {
                self.blocks[s as usize].preds.push(bi as B);
            }
        }
    }

    /// Number of uses of each value (instruction operands and terminators).
    pub fn use_counts(&self) -> Vec<u32> {
        let mut n = vec![0u32; self.insts.len()];
        for (bi, b) in self.blocks.iter().enumerate() {
            for &v in &b.insts {
                for &a in self.insts[v as usize].args.as_slice() {
                    if a != NOV {
                        n[a as usize] += 1;
                    }
                }
            }
            for u in self.term_uses(bi as B) {
                n[u as usize] += 1;
            }
        }
        n
    }
}

/// Debug rendering of the IR (used by tests and while developing).
pub fn dump(f: &Func) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        let _ = writeln!(
            s,
            "b{bi} [{:#x}..{:#x}) preds={:?}",
            b.start, b.end, b.preds
        );
        for &v in &b.insts {
            let i = &f.insts[v as usize];
            let args: Vec<String> = i
                .args
                .as_slice()
                .iter()
                .map(|a| {
                    if *a == NOV {
                        "_".into()
                    } else {
                        format!("v{a}")
                    }
                })
                .collect();
            let extra = match i.op {
                Op::Asm(t) | Op::Intrin(t) | Op::IntrinSE(t) => {
                    format!(" \"{}\"", f.strs[t as usize])
                }
                _ => String::new(),
            };
            let _ = writeln!(
                s,
                "  v{v}: {:?} = {:?}{extra}({})  @{:#x}",
                i.ty,
                i.op,
                args.join(", "),
                i.addr
            );
        }
        let _ = writeln!(s, "  {:?}", b.term);
    }
    s
}
