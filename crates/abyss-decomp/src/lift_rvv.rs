//! RISC-V vector extension: every instruction is kept as an operation named after it
//! (`vadd_vv(a, b, vl)`), with `vl` as an explicit operand. What the operation computes
//! depends on the element type set by the last `vsetvli`, which is not tracked: its
//! name carries it (`vsetvli_e8_m1_ta_ma(n)`), and the value it returns is the `vl` the
//! operations that follow take.

use crate::cfg::{Cfg, End};
use crate::dis::{Dec, Raw};
use crate::ir::*;
use crate::lift::Lifter;
use crate::rv::RvInsn;
use crate::rvv::{self, VArg, VKind};
use crate::rvvty::RvvTy;
use crate::InsnKind;
use std::collections::HashMap;

/// The type setting as it is followed through a block: the one in force (`None`: not
/// known), and the integer registers known to hold one, for `vsetvl`, which takes the
/// setting from a register: a constant loaded there, or the setting read from the
/// control register earlier, to be put back.
#[derive(Clone, Copy)]
struct TypeState {
    cur: Option<u16>,
    held: [Option<u16>; 32],
}

impl TypeState {
    fn at(cur: Option<u16>) -> TypeState {
        TypeState { cur, held: [None; 32] }
    }

    /// Follow `d`. Returns the setting a `vsetvl` there takes from its register, when
    /// that is known.
    fn step(&mut self, d: &Dec) -> Option<u16> {
        use crate::rv::Op as R;
        let Raw::Rv(i) = &d.raw else { return None };
        if matches!(d.kind, InsnKind::Call | InsnKind::IndirectCall) {
            // A call leaves the setting as the callee had it, and the registers as
            // it pleased.
            *self = TypeState::at(None);
            return None;
        }
        if i.op.is_vector() {
            let v = rvv::decode(i.raw)?;
            let mut resolved = None;
            if v.kind == VKind::Config {
                self.cur = match v.args.get(1) {
                    Some(VArg::VType(z)) => Some(*z),
                    Some(VArg::X(r)) => {
                        resolved = self.held[(*r & 31) as usize];
                        resolved
                    }
                    _ => None,
                };
            }
            if let Some(VArg::X(r)) = v.dst {
                self.held[(r & 31) as usize] = None;
            }
            return resolved;
        }
        let held = match i.op {
            // li, mv
            R::Addi if i.rs1 == 0 => (0..0x200).contains(&i.imm).then_some(i.imm as u16),
            R::Addi if i.imm == 0 => self.held[(i.rs1 & 31) as usize],
            R::Add if i.rs1 == 0 => self.held[(i.rs2 & 31) as usize],
            // csrr rd, vtype
            R::Csrrs if i.aux == 0xc21 && i.rs1 == 0 => self.cur,
            _ => None,
        };
        let (_, written, _, _) = crate::peek::rv_regs(i);
        if written < 32 {
            self.held[written as usize] = if written == 0 { None } else { held };
        }
        None
    }
}

/// The type setting (`vtype`) at the start of every block, where every way into the
/// block agrees on it; and for the `vsetvl` instructions whose register is known to
/// hold one, that setting by the address of the instruction.
pub(crate) fn types_at_blocks(decs: &[Dec], cfg: &Cfg) -> (Vec<Option<u16>>, HashMap<u64, u16>) {
    #[derive(Clone, Copy, PartialEq)]
    enum S {
        Unreached,
        Known(u16),
        Unknown,
    }
    let n = cfg.blocks.len();
    let mut at = vec![S::Unreached; n];
    let mut resolved: HashMap<u64, u16> = HashMap::new();
    if n == 0 {
        return (Vec::new(), resolved);
    }
    at[0] = S::Unknown;
    loop {
        let mut changed = false;
        resolved.clear();
        for b in 0..n {
            let cur = match at[b] {
                S::Unreached => continue,
                S::Known(z) => Some(z),
                S::Unknown => None,
            };
            let blk = &cfg.blocks[b];
            let mut state = TypeState::at(cur);
            for d in &decs[blk.first..blk.first + blk.count] {
                if let Some(z) = state.step(d) {
                    resolved.insert(d.addr, z);
                }
            }
            let out = match state.cur {
                Some(z) => S::Known(z),
                None => S::Unknown,
            };
            let succs: Vec<usize> = match &blk.kind {
                End::Fall(t) | End::Jump(t) => vec![*t],
                End::Cond(t, f) => vec![*t, *f],
                End::Switch(ts) => ts.clone(),
                _ => Vec::new(),
            };
            for s in succs {
                let merged = match at[s] {
                    S::Unreached => out,
                    cur if cur == out => cur,
                    _ => S::Unknown,
                };
                if merged != at[s] {
                    at[s] = merged;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let at = at
        .iter()
        .map(|s| match s {
            S::Known(z) => Some(*z),
            _ => None,
        })
        .collect();
    (at, resolved)
}

/// What a function's vector instructions say about how to model them.
#[derive(Default)]
pub(crate) struct Scan {
    /// Registers named as operands, one bit each.
    regs: u32,
    /// Register group sizes (LMUL) set somewhere: bits 0 to 3 for 1, 2, 4, 8.
    groups: u8,
    /// Some instruction widens or narrows: one of its operands is a group twice the
    /// size set.
    doubles: bool,
    /// Some setting keeps tail or masked-off elements of the destination.
    pub keep: bool,
}

impl Scan {
    pub fn add(&mut self, i: &RvInsn) {
        let Some(v) = rvv::decode(i.raw) else { return };
        for a in v.dst.iter().chain(v.args.iter()) {
            match a {
                VArg::V(n) => self.regs |= 1 << n,
                VArg::Mask => self.regs |= 1,
                VArg::VType(z) => {
                    self.keep |= rvv::vtype_keeps(*z);
                    if let 0..=3 = z & 7 {
                        self.groups |= 1 << (z & 7);
                    }
                }
                _ => {}
            }
        }
        if v.name == "vsetvl" {
            // The type comes from a register: anything.
            self.keep = true;
            self.groups |= 0b1111;
        }
        self.doubles |= ["vw", "vfw", "vn", "vfn"].iter().any(|p| v.name.starts_with(p));
    }

    /// Two registers named in the function that one register group would cover:
    /// writing the group changes the other register, which is not modelled.
    pub fn overlap(&self) -> Option<(u32, u32)> {
        let groups = if self.doubles {
            self.groups | (self.groups << 1)
        } else {
            self.groups
        };
        for g in 1..=3u32 {
            if groups & (1 << g) == 0 {
                continue;
            }
            let size = 1u32 << g;
            for a in (0..32).step_by(size as usize) {
                if self.regs & (1 << a) == 0 {
                    continue;
                }
                for b in a + 1..a + size {
                    if self.regs & (1 << b) != 0 {
                        return Some((a, b));
                    }
                }
            }
        }
        None
    }
}

fn type_name(z: u16) -> String {
    match rvv::vtype_text(z) {
        Some(t) => t.replace(", ", "_"),
        None => format!("{z:#x}"),
    }
}

/// In the name of an operation that takes the floating-point rounding mode as an
/// operand (in front of the vector length), as the intrinsics of C do:
/// `vfadd_vv_rm(a, b, rtz, vl)`.
pub(crate) const RM: &str = "_rm";

/// Is this the name of a vector operation that has the floating-point rounding mode
/// among its operands?
pub(crate) fn takes_frm(name: &str) -> bool {
    name.starts_with("vf") && name.contains(RM)
}
pub(crate) const GROUP: &str = "__vgroup";
pub(crate) const PART: &str = "__vpart";
/// One field of what a segment load read or of a tuple, and the fields a segment store
/// writes or a tuple is made of.
pub(crate) const FIELD: &str = "__vfield";
pub(crate) const FIELDS: &str = "__vfields";
/// The two registers a function can return a vector in (data, mask), for the analysis
/// of returns to choose from when no prototype says which.
pub(crate) const VRET: &str = "__vret";

/// The registers vector arguments are passed in: the first mask in `v0`, everything
/// else in `v8` to `v23`.
pub(crate) const ARG_REGS: [u8; 17] = [0, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23];

/// Is this location a register a vector argument can arrive in?
pub(crate) fn is_arg_loc(loc: u32) -> bool {
    loc.checked_sub(LOC_XREG).map(|r| r < 32 && ARG_REGS.contains(&(r as u8))).unwrap_or(false)
}

/// The value of type `t` that the registers from `first` hold: an argument at a call,
/// the result at a return.
pub(crate) fn typed_value(l: &mut Lifter, first: u8, t: &RvvTy) -> V {
    let n = t.group();
    if t.fields > 1 {
        let parts: Vec<V> = (0..t.fields).map(|f| group(l, first + f * n, n)).collect();
        l.intrin(FIELDS, Ty::VScal, &parts)
    } else {
        group(l, first, n)
    }
}

/// Put a value of type `t` into the registers from `first`: a parameter at entry, the
/// result of a call.
pub(crate) fn set_typed(l: &mut Lifter, first: u8, t: &RvvTy, v: V) {
    let n = t.group();
    if t.fields > 1 {
        for f in 0..t.fields {
            let idx = l.c(Ty::I64, f as u64);
            let field = l.intrin(FIELD, Ty::VScal, &[v, idx]);
            set_group(l, first + f * n, n, field);
        }
    } else {
        set_group(l, first, n, v);
    }
}

/// The value of the group of `n` registers that starts at register `first`. Each
/// register is a location of its own: the group is put together from them here, and
/// `join_groups` takes that apart again where the registers hold one group value.
pub(crate) fn group(l: &mut Lifter, first: u8, n: u8) -> V {
    let base = l.get(LOC_XREG + first as u32);
    if n <= 1 || first as u32 + n as u32 > 32 {
        return base;
    }
    let mut parts = vec![base];
    for k in 1..n as u32 {
        parts.push(l.get(LOC_XREG + first as u32 + k));
    }
    l.intrin(GROUP, Ty::VScal, &parts)
}

/// Write the group of `n` registers that starts at `first`: the first register stands
/// for the group, each of the others holds its part of it.
pub(crate) fn set_group(l: &mut Lifter, first: u8, n: u8, r: V) {
    l.set(LOC_XREG + first as u32, r);
    if first as u32 + n as u32 > 32 {
        return;
    }
    for k in 1..n as u32 {
        let idx = l.c(Ty::I64, k as u64);
        let part = l.intrin(PART, Ty::VScal, &[r, idx]);
        l.set(LOC_XREG + first as u32 + k, part);
    }
}

/// After SSA construction: a group read from registers that all hold their part of
/// one group value is that value.
pub(crate) fn join_groups(f: &mut Func) -> bool {
    let (Some(group), part) = (
        f.strs.iter().position(|s| s == GROUP).map(|k| k as u32),
        f.strs.iter().position(|s| s == PART).map(|k| k as u32),
    ) else {
        return false;
    };
    // Block of each phi, to tell phis of one join from phis of different ones.
    let mut phi_block: std::collections::HashMap<V, usize> = std::collections::HashMap::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for &v in &b.insts {
            if f.op(v) == Op::Phi {
                phi_block.insert(v, bi);
            }
        }
    }
    // Is `m` part `k` of the group `b` stands for?
    fn fits(
        f: &Func,
        part: Option<u32>,
        phi_block: &std::collections::HashMap<V, usize>,
        b: V,
        m: V,
        k: u64,
        seen: &mut Vec<(V, V)>,
    ) -> bool {
        let (b, m) = (f.res_ro(b), f.res_ro(m));
        match (f.op(b), f.op(m)) {
            (_, Op::Intrin(n)) if Some(n) == part => {
                f.res_ro(f.arg(m, 0)) == b && f.cst(f.arg(m, 1)) == Some(k)
            }
            // Registers nobody wrote: the group as the caller, or a call, left it.
            (Op::Init(x), Op::Init(y)) | (Op::Clobber(x), Op::Clobber(y)) => y as u64 == x as u64 + k,
            (Op::Undef, Op::Undef) => true,
            (Op::Phi, Op::Phi) => {
                if seen.contains(&(b, m)) {
                    return true;
                }
                if phi_block.get(&b) != phi_block.get(&m) || f.args(b).len() != f.args(m).len() || seen.len() > 64 {
                    return false;
                }
                seen.push((b, m));
                let (xs, ys) = (f.args(b).to_vec(), f.args(m).to_vec());
                xs.iter().zip(ys.iter()).all(|(&x, &y)| {
                    x != NOV && y != NOV && fits(f, part, phi_block, x, y, k, seen)
                })
            }
            _ => false,
        }
    }
    let mut joined = false;
    let all: Vec<V> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
    for v in all {
        if f.op(v) != Op::Intrin(group) || f.fwd[v as usize] != v {
            continue;
        }
        let args = f.args(v).to_vec();
        let whole = args[1..]
            .iter()
            .enumerate()
            .all(|(k, &m)| fits(f, part, &phi_block, args[0], m, k as u64 + 1, &mut Vec::new()));
        if whole {
            let b = f.res_ro(args[0]);
            f.replace(v, b);
            joined = true;
        }
    }
    if joined {
        f.compact();
    }
    joined
}

/// What ends the name of an operation under a type setting that keeps part of the
/// destination: its first operand is the destination as it was.
pub(crate) const KEEP: &str = "_keep";

/// After simplification: an operation that keeps part of what its destination held,
/// where that is nothing anybody put there (what a call left, or what a register that
/// is no parameter held on entry), keeps nothing that can be told from anything else:
/// it is the plain operation. `params`: the registers vector arguments arrive in may
/// hold parameters.
pub(crate) fn drop_undefined_keeps(f: &mut Func, params: bool) -> bool {
    let all: Vec<V> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
    let mut changed = false;
    for v in all {
        let (n, se) = match f.op(v) {
            Op::Intrin(n) => (n, false),
            Op::IntrinSE(n) => (n, true),
            _ => continue,
        };
        let name = &f.strs[n as usize];
        if !name.contains(KEEP) || f.args(v).is_empty() {
            continue;
        }
        let undefined = match f.op(f.arg(v, 0)) {
            Op::Clobber(_) | Op::Undef => true,
            Op::Init(l) => (LOC_XREG..LOC_XREG + 32).contains(&l) && !(params && is_arg_loc(l)),
            _ => false,
        };
        if !undefined {
            continue;
        }
        let id = f.intern(&name.replacen(KEEP, "", 1));
        f.insts[v as usize].op = if se { Op::IntrinSE(id) } else { Op::Intrin(id) };
        let rest = f.args(v)[1..].to_vec();
        f.insts[v as usize].args = Args::from_vec(rest);
        changed = true;
    }
    changed
}

/// After SSA construction: a tuple made of all the fields of one tuple, in order, is
/// that tuple (one passed on whole, as a parameter is to a call or to the caller).
pub(crate) fn join_fields(f: &mut Func) -> bool {
    let (Some(fields), Some(field)) = (
        f.strs.iter().position(|s| s == FIELDS).map(|k| k as u32),
        f.strs.iter().position(|s| s == FIELD).map(|k| k as u32),
    ) else {
        return false;
    };
    let mut joined = false;
    let all: Vec<V> = f.blocks.iter().flat_map(|b| b.insts.iter().copied()).collect();
    for v in all {
        if f.op(v) != Op::Intrin(fields) || f.fwd[v as usize] != v {
            continue;
        }
        let args = f.args(v).to_vec();
        let whole = |k: usize, a: V| -> Option<V> {
            let a = f.res_ro(a);
            (f.op(a) == Op::Intrin(field) && f.cst(f.arg(a, 1)) == Some(k as u64)).then(|| f.res_ro(f.arg(a, 0)))
        };
        let Some(t) = args.first().and_then(|&a| whole(0, a)) else { continue };
        // Every field of it, and it has no more than these.
        let same = args.iter().enumerate().all(|(k, &a)| whole(k, a) == Some(t));
        let declared = matches!(f.op(t), Op::Param(_) | Op::Call | Op::RetF);
        if same && declared {
            f.replace(v, t);
            joined = true;
        }
    }
    if joined {
        f.compact();
    }
    joined
}

pub(crate) fn lift_vector(l: &mut Lifter, i: &RvInsn) -> Option<Option<V>> {
    let v = rvv::decode(i.raw)?;
    let mut name = v.name.replace('.', "_");
    // What the result is rounded by is an operand: the fixed-point mode always (a
    // function sets it before it uses it), the floating-point one where the function
    // sets it itself.
    // A shift by nothing drops no bits: there is nothing to round, and compilers do
    // not set a mode for it.
    let unrounded = (v.name.starts_with("vnclip") || v.name.starts_with("vssr"))
        && v.args.get(1) == Some(&VArg::Imm(0));
    let rounds = match rvv::rounding(&v.name) {
        Some(rvv::Rounding::Float) if !l.uses_frm => None,
        Some(rvv::Rounding::Fixed) if unrounded => None,
        r => r,
    };
    if rounds == Some(rvv::Rounding::Float) {
        name.push_str(RM);
    }
    if v.kind == VKind::Config {
        let Some(VArg::X(rd)) = v.dst else { return None };
        // The application vector length: a register, everything (`-1`) when the
        // register is zero, or as it is when the destination is zero too.
        let avl = match v.args.first()? {
            VArg::X(0) if rd == 0 => None,
            VArg::X(0) => Some(l.c(Ty::I64, u64::MAX)),
            VArg::X(r) => Some(l.get(*r as u32)),
            VArg::Imm(n) => Some(l.c(Ty::I64, *n as u64)),
            _ => return None,
        };
        let vl = match (v.args.get(1)?, avl) {
            (VArg::VType(z), Some(n)) => l.intrin(&format!("{name}_{}", type_name(*z)), Ty::I64, &[n]),
            (VArg::VType(z), None) => {
                let old = l.get(LOC_VL);
                l.intrin(&format!("vtype_{}", type_name(*z)), Ty::I64, &[old])
            }
            (VArg::X(r), n) => {
                let n = match n {
                    Some(n) => n,
                    None => l.get(LOC_VL),
                };
                match l.rvv_held.get(&l.addr).copied() {
                    // The register holds a setting that is known here: named like
                    // the ones written in the instruction.
                    Some(z) => l.intrin(&format!("{name}_{}", type_name(z)), Ty::I64, &[n]),
                    None => {
                        let ty = if *r == 0 {
                            l.c(Ty::I64, 0)
                        } else {
                            l.get(*r as u32)
                        };
                        l.intrin(&name, Ty::I64, &[n, ty])
                    }
                }
            }
            _ => return None,
        };
        l.set(LOC_VL, vl);
        if rd != 0 {
            l.set(rd as u32, vl);
        }
        l.rvv_type = match v.args.get(1) {
            Some(VArg::VType(z)) => Some(*z),
            _ => l.rvv_held.get(&l.addr).copied(),
        };
        return Some(None);
    }
    let mut args: Vec<V> = Vec::new();
    // Does the type setting keep part of the destination: the elements past `vl`
    // (tu), or those the mask leaves out (mu)? Where the setting is not known here,
    // go by whether any setting in the function does.
    let keeps = match l.rvv_type {
        Some(z) => z & 0x40 == 0 || (v.masked() && z & 0x80 == 0),
        None => l.rvv_keep,
    };
    // How many registers each operand is. Without the type setting that is not
    // known: each is taken to be one, and the function gets a warning if that can
    // matter.
    let sizes = match l.rvv_type {
        Some(z) => rvv::group_sizes(&v, z),
        // Whole registers and single elements: how many is in the instruction.
        None if !v.uses_vl => rvv::group_sizes(&v, 0),
        None => {
            l.rvv_blind = true;
            rvv::Sizes {
                dst: 1,
                args: vec![1; v.args.len()],
                fields: 1,
            }
        }
    };
    let (dst_n, arg_n, fields) = (sizes.dst, sizes.args, sizes.fields.max(1));
    // The destination as it was, where the instruction or the type setting keeps
    // part of it.
    let old = match v.dst {
        Some(VArg::V(n)) if v.reads_dst || (keeps && v.uses_vl) => Some(n),
        _ => None,
    };
    if let Some(n) = old {
        args.push(group(l, n, dst_n));
        if !v.reads_dst {
            name.push_str(KEEP);
        }
    }
    for (k, a) in v.args.iter().enumerate() {
        args.push(match a {
            // What a segment store writes: its fields, one group after the other.
            VArg::V(n) if k == 0 && v.kind == VKind::Store && fields > 1 => {
                let each = arg_n[k] / fields;
                let mut parts = Vec::new();
                for f in 0..fields {
                    parts.push(group(l, *n + f * each, each));
                }
                l.intrin(FIELDS, Ty::VScal, &parts)
            }
            VArg::V(n) => group(l, *n, arg_n[k]),
            VArg::X(0) => l.c(Ty::I64, 0),
            VArg::X(n) | VArg::Mem(n) => l.get(*n as u32),
            VArg::F(n) => l.get(LOC_FREG + *n as u32),
            VArg::Imm(k) => l.c(Ty::I64, *k as u64),
            VArg::Mask => l.get(LOC_XREG),
            VArg::VType(_) => return None,
        });
    }
    if v.masked() {
        name.push_str("_m");
    }
    match rounds {
        Some(rvv::Rounding::Fixed) => args.push(l.get(LOC_VXRM)),
        Some(rvv::Rounding::Float) => args.push(l.get(LOC_FRM)),
        None => {}
    }
    if v.uses_vl {
        args.push(l.get(LOC_VL));
    }
    // The types the instruction gives its operands, where the type setting is known
    // (or does not matter): of the result, of the destination as it was, and of each
    // argument.
    let (dst_ty, arg_tys) = match l.rvv_type {
        Some(z) => crate::rvvty::value_types(&v, z),
        None if !v.uses_vl && v.kind != VKind::Arith => crate::rvvty::value_types(&v, 0),
        None => (None, Vec::new()),
    };
    let first = old.is_some() as usize;
    let note = |l: &mut Lifter, r: V| {
        if unrounded {
            l.f.vec_unrounded.insert(r);
        }
        if let (Some(t), true) = (dst_ty, first == 1) {
            l.f.vec_uses.push((r, 0, t));
        }
        for (k, t) in arg_tys.iter().enumerate() {
            if let Some(t) = t {
                l.f.vec_uses.push((r, (first + k) as u8, *t));
            }
        }
        if let (Some(t), Some(VArg::V(_))) = (dst_ty, v.dst) {
            l.f.vec_ty.insert(r, t);
            if crate::rvvty::moves_only(&v) {
                l.f.vec_moved.insert(r);
            }
            if crate::rvvty::sign_free(&v) {
                l.f.vec_free.insert(r);
            }
        }
    };
    // A move of whole registers is a copy of what they hold.
    if let (VKind::Arith, Some(VArg::V(n)), false, [VArg::V(from)]) = (v.kind, v.dst, v.uses_vl, &v.args[..]) {
        if v.name.starts_with("vmv") && v.name.ends_with("r.v") {
            let value = group(l, *from, dst_n);
            set_group(l, n, dst_n, value);
            return Some(None);
        }
    }
    match (v.kind, v.dst) {
        (VKind::Store, _) => {
            let r = l.intrin_se(&name, Ty::Void, &args);
            note(l, r);
        }
        (VKind::Load, Some(VArg::V(n))) => {
            // Reads memory: keeps its place among the stores.
            let r = l.intrin_se(&name, Ty::VScal, &args);
            note(l, r);
            if fields > 1 {
                // A segment load: each field is a group of its own.
                let each = dst_n / fields;
                for f in 0..fields {
                    let idx = l.c(Ty::I64, f as u64);
                    let field = l.intrin(FIELD, Ty::VScal, &[r, idx]);
                    set_group(l, n + f * each, each, field);
                }
            } else {
                set_group(l, n, dst_n, r);
            }
            if v.sets_vl {
                // The load stops at the first element it cannot read.
                let vl = l.intrin("__vl_after", Ty::I64, &[r]);
                l.set(LOC_VL, vl);
            }
        }
        (_, Some(VArg::V(n))) => {
            let r = l.intrin(&name, Ty::VScal, &args);
            note(l, r);
            set_group(l, n, dst_n, r);
        }
        (_, Some(VArg::X(n))) => {
            let r = l.intrin(&name, Ty::I64, &args);
            note(l, r);
            if n != 0 {
                l.set(n as u32, r);
            }
        }
        (_, Some(VArg::F(n))) => {
            let r = l.intrin(&name, Ty::Vec, &args);
            note(l, r);
            l.set(LOC_FREG + n as u32, r);
        }
        _ => return None,
    }
    Some(None)
}
