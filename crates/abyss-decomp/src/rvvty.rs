//! The types of RISC-V vector values as C has them (`vint32m1_t`, `vbool8_t`,
//! `vfloat32m2x3_t`), and the registers the calling convention gives them.

use crate::ir::{Func, Op, Term, NOV, V};
use crate::rvv::{VArg, VInsn, VKind};
use crate::types::*;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RvvKind {
    Int,
    Uint,
    Float,
    /// The other sixteen-bit float format (`vbfloat16m1_t`).
    BFloat,
    /// A mask: one bit an element.
    Bool,
}

/// One vector type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct RvvTy {
    pub kind: RvvKind,
    /// Element width in bits. For a mask: how many bits of a register one element of
    /// the vectors it belongs to takes (the `n` of `vbool<n>_t`).
    pub sew: u8,
    /// Register group size as a power of two: -3 (an eighth of a register) to 3.
    pub lmul: i8,
    /// Fields of a tuple; 1 for a plain vector.
    pub fields: u8,
}

impl RvvTy {
    /// Registers one field takes.
    pub fn group(&self) -> u8 {
        if self.kind == RvvKind::Bool {
            1
        } else {
            1 << self.lmul.clamp(0, 3)
        }
    }

    /// Registers the whole value takes.
    pub fn registers(&self) -> u8 {
        self.group() * self.fields.max(1)
    }

    /// The type as `<riscv_vector.h>` names it.
    pub fn name(&self) -> String {
        if self.kind == RvvKind::Bool {
            return format!("vbool{}_t", self.sew);
        }
        let kind = match self.kind {
            RvvKind::Int => "int",
            RvvKind::Uint => "uint",
            RvvKind::Float => "float",
            _ => "bfloat",
        };
        let lmul = if self.lmul < 0 {
            format!("mf{}", 1 << -self.lmul)
        } else {
            format!("m{}", 1 << self.lmul)
        };
        let tuple = if self.fields > 1 {
            format!("x{}", self.fields)
        } else {
            String::new()
        };
        format!("v{kind}{}{lmul}{tuple}_t", self.sew)
    }

    /// The type a name of `<riscv_vector.h>` stands for: `vint32m1_t`, or the
    /// compiler's own name for it, `__rvv_int32m1_t`.
    pub fn parse(name: &str) -> Option<RvvTy> {
        let s = name.strip_prefix("__rvv_").or_else(|| name.strip_prefix('v'))?;
        let s = s.strip_suffix("_t")?;
        let (kind, rest) = [
            ("uint", RvvKind::Uint),
            ("int", RvvKind::Int),
            ("bfloat", RvvKind::BFloat),
            ("float", RvvKind::Float),
            ("bool", RvvKind::Bool),
        ]
        .iter()
        .find_map(|(p, k)| s.strip_prefix(p).map(|r| (*k, r)))?;
        let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        let sew: u8 = rest[..digits].parse().ok()?;
        let rest = &rest[digits..];
        if kind == RvvKind::Bool {
            return (rest.is_empty() && sew.is_power_of_two() && sew <= 64).then_some(RvvTy {
                kind,
                sew,
                lmul: 0,
                fields: 1,
            });
        }
        if !matches!(sew, 8 | 16 | 32 | 64) {
            return None;
        }
        let rest = rest.strip_prefix('m')?;
        let (frac, rest) = match rest.strip_prefix('f') {
            Some(r) => (true, r),
            None => (false, rest),
        };
        let (lmul, fields) = match rest.split_once('x') {
            Some((l, n)) => (l, n.parse::<u8>().ok()?),
            None => (rest, 1),
        };
        let lmul: i8 = match lmul {
            "1" if !frac => 0,
            "2" => 1,
            "4" => 2,
            "8" => 3,
            _ => return None,
        };
        if !(1..=8).contains(&fields) {
            return None;
        }
        Some(RvvTy {
            kind,
            sew,
            lmul: if frac { -lmul } else { lmul },
            fields,
        })
    }
}

/// The types an instruction gives its vector operands under the type setting `vtype`:
/// (result, each argument in the order of [`VInsn::args`]); `None` for what is no
/// vector, or where the instruction does not say. Integers are signed unless the
/// instruction is one that takes them as unsigned; what only moves elements calls
/// them integers too (see [`moves_only`]).
pub(crate) fn value_types(v: &VInsn, vtype: u16) -> (Option<RvvTy>, Vec<Option<RvvTy>>) {
    let l: i32 = match vtype & 7 {
        n @ 0..=3 => n as i32,
        5 => -3,
        6 => -2,
        7 => -1,
        _ => 0,
    };
    let s: i32 = 8 << ((vtype >> 3) & 3);
    let mk = |kind: RvvKind, sew: i32, lmul: i32| -> Option<RvvTy> {
        (matches!(sew, 8 | 16 | 32 | 64) && (-3..=3).contains(&lmul)).then_some(RvvTy {
            kind,
            sew: sew as u8,
            lmul: lmul as i8,
            fields: 1,
        })
    };
    // A mask has one bit for each element: its type is named after how many bits of
    // a register an element takes.
    let ratio = if l >= 0 { s >> l } else { s << -l };
    let mask = (1..=64).contains(&ratio).then_some(RvvTy {
        kind: RvvKind::Bool,
        sew: ratio as u8,
        lmul: 0,
        fields: 1,
    });
    let name = v.name.as_str();
    let (stem, sfx) = name.split_once('.').unwrap_or((name, ""));
    let float = (stem.starts_with("vf") && stem != "vfirst") || stem.starts_with("vmf");
    // The bit manipulation, the carry-less multiplication and the cryptography are
    // defined on unsigned elements.
    let bits = matches!(
        stem,
        "vandn" | "vbrev" | "vbrev8" | "vrev8" | "vclz" | "vctz" | "vrol" | "vror" | "vwsll" | "vclmul" | "vclmulh"
            | "vghsh" | "vgmul"
    ) || (stem == "vcpop" && sfx == "v")
        || stem.starts_with("vaes")
        || stem.starts_with("vsha2")
        || stem.starts_with("vsm3")
        || stem.starts_with("vsm4");
    let unsigned = !float && (bits || stem == "vzext" || (stem.ends_with('u') && !stem.ends_with("su")));
    let kind = if float {
        RvvKind::Float
    } else if unsigned {
        RvvKind::Uint
    } else {
        RvvKind::Int
    };
    let data = mk(kind, s, l);
    let mut dst = match v.dst {
        Some(VArg::V(_)) => data,
        _ => None,
    };
    let mut args: Vec<Option<RvvTy>> = v
        .args
        .iter()
        .map(|a| match a {
            VArg::V(_) => data,
            VArg::Mask => mask,
            _ => None,
        })
        .collect();
    let vecs: Vec<usize> = (0..v.args.len()).filter(|&k| matches!(v.args[k], VArg::V(_))).collect();
    let log2 = |n: i32| n.trailing_zeros() as i32;
    match v.kind {
        VKind::Config => {}
        VKind::Load | VKind::Store => {
            // The element width is in the name: vle32.v, vluxei16.v, vlseg3e8ff.v.
            let digits = |from: usize| -> i32 {
                let n: String = name[from..].chars().take_while(|c| c.is_ascii_digit()).collect();
                n.parse().unwrap_or(8)
            };
            let indexed = name.contains("xei") || name.contains("xseg");
            let eew = match name.rfind('e') {
                Some(p) if name[p + 1..].starts_with('i') => digits(p + 2),
                Some(p) => digits(p + 1),
                None => 8,
            };
            let by_width = l + log2(eew) - log2(s);
            let fields = match name.find("seg") {
                Some(p) => digits(p + 3) as u8,
                None => 1,
            };
            let whole = name.starts_with("vl") && name.contains("re") || name.ends_with("r.v");
            let mut d = if whole {
                // As many registers as the name says, whatever is in them: that says
                // nothing about the elements.
                None
            } else if name == "vlm.v" || name == "vsm.v" {
                mask
            } else if indexed {
                mk(RvvKind::Int, s, l)
            } else {
                mk(RvvKind::Int, eew, by_width)
            };
            if let (Some(t), false) = (d.as_mut(), whole) {
                t.fields = fields.max(1);
            }
            let index = mk(RvvKind::Uint, eew, by_width);
            if v.kind == VKind::Load {
                dst = d;
                for &k in &vecs {
                    args[k] = index;
                }
            } else {
                for (n, &k) in vecs.iter().enumerate() {
                    args[k] = if n == 0 { d } else { index };
                }
            }
        }
        VKind::Arith => {
            let narrows =
                matches!(stem, "vnsrl" | "vnsra" | "vnclip" | "vnclipu" | "vfncvt" | "vfncvtbf16");
            let widens = stem.starts_with("vw") || stem.starts_with("vfw");
            let wide = mk(kind, 2 * s, l + 1);
            let cipher = stem.starts_with("vaes") || stem.starts_with("vsm4");
            if sfx == "vs" && !cipher {
                // A reduction: one element, in a register of its own.
                let one = mk(kind, if widens { 2 * s } else { s }, 0);
                dst = one;
                if let Some(&k) = vecs.get(1) {
                    args[k] = one;
                }
            } else if widens {
                dst = wide;
                if sfx.starts_with('w') {
                    if let Some(&k) = vecs.first() {
                        args[k] = wide;
                    }
                }
            } else if narrows {
                if let Some(&k) = vecs.first() {
                    args[k] = wide;
                }
            } else if matches!(stem, "vzext" | "vsext") {
                let by = match sfx {
                    "vf8" => 8,
                    "vf4" => 4,
                    _ => 2,
                };
                if let Some(&k) = vecs.first() {
                    args[k] = mk(kind, s / by, l - log2(by));
                }
            } else if sfx == "mm" || matches!(name, "vmsbf.m" | "vmsif.m" | "vmsof.m") {
                dst = mask;
                for &k in &vecs {
                    args[k] = mask;
                }
            } else if matches!(name, "vcpop.m" | "vfirst.m" | "viota.m") {
                if let Some(&k) = vecs.first() {
                    args[k] = mask;
                }
                if name == "viota.m" {
                    dst = mk(RvvKind::Uint, s, l);
                }
            } else if stem.strip_prefix("vmv").map(|r| r.ends_with('r')).unwrap_or(false) {
                // Whole registers, whatever is in them.
                dst = None;
                for &k in &vecs {
                    args[k] = None;
                }
            } else if name == "vrgatherei16.vv" {
                if let Some(&k) = vecs.get(1) {
                    args[k] = mk(RvvKind::Uint, 16, l + 4 - log2(s));
                }
            } else if matches!(name, "vrgather.vv") {
                if let Some(&k) = vecs.get(1) {
                    args[k] = mk(RvvKind::Uint, s, l);
                }
            } else if matches!(name, "vid.v" | "vfclass.v") {
                dst = mk(RvvKind::Uint, s, l);
            }
            // Conversions name what they make and what of: vfcvt.xu.f.v, vfncvt.f.x.w.
            if matches!(stem, "vfcvt" | "vfwcvt" | "vfncvt") {
                let of = |t: &str| match t {
                    "xu" => Some(RvvKind::Uint),
                    "x" => Some(RvvKind::Int),
                    "f" => Some(RvvKind::Float),
                    _ => None,
                };
                let parts: Vec<&str> = sfx.split('.').filter(|p| !matches!(*p, "rtz" | "rod")).collect();
                if let [to, from, _] = parts[..] {
                    if let (Some(t), Some(k)) = (dst.as_mut(), of(to)) {
                        t.kind = k;
                    }
                    if let (Some(&a), Some(k)) = (vecs.first(), of(from)) {
                        if let Some(t) = args[a].as_mut() {
                            t.kind = k;
                        }
                    }
                }
            }
            if matches!(stem, "vfncvtbf16") {
                if let Some(t) = dst.as_mut() {
                    t.kind = RvvKind::BFloat;
                }
            }
            if matches!(stem, "vfwcvtbf16" | "vfwmaccbf16") {
                for &k in &vecs {
                    if let Some(t) = args[k].as_mut() {
                        t.kind = RvvKind::BFloat;
                    }
                }
            }
            // A comparison or a carry-out leaves a mask.
            if sfx != "mm" && (stem.starts_with("vms") || stem.starts_with("vmf") || stem == "vmadc") {
                dst = mask;
            }
            // The mask or carry that vmerge, vadc, vcompress and their kin name as
            // their last operand.
            if sfx.len() >= 2 && sfx.ends_with('m') && sfx != "mm" {
                if let Some(&k) = vecs.last() {
                    args[k] = mask;
                }
            }
        }
    }
    (dst, args)
}

/// Does the instruction compute the same bits whether its elements are signed or not
/// (an addition, a logical operation, a move)? Then what it makes of unsigned
/// elements is unsigned.
pub(crate) fn sign_free(v: &VInsn) -> bool {
    let stem = v.name.split('.').next().unwrap_or("");
    moves_only(v)
        || matches!(
            stem,
            "vadd" | "vsub" | "vrsub" | "vand" | "vor" | "vxor" | "vsll" | "vsrl" | "vmul" | "vmacc" | "vnmsac"
                | "vmadd" | "vnmsub" | "vadc" | "vsbc" | "vredsum" | "vredand" | "vredor" | "vredxor"
        )
}

/// Does the instruction only move elements about, whatever they are (a load, a move,
/// a choice, a slide, a gather)? Then what it makes is of the kind its uses say.
pub(crate) fn moves_only(v: &VInsn) -> bool {
    let stem = v.name.split('.').next().unwrap_or("");
    v.kind == VKind::Load
        || matches!(
            stem,
            "vmv" | "vmerge" | "vslideup" | "vslidedown" | "vslide1up" | "vslide1down" | "vrgather" | "vrgatherei16"
                | "vcompress"
        )
}

/// After the passes that move values between registers and the frame: every vector
/// value gets the type the instruction that made it gives it, or, where none did (a
/// parameter, a value carried around a loop), the type the instructions that take it
/// agree on. Whether elements are unsigned or floating-point is taken from the uses
/// where the maker does not say.
///
/// `returned`: the vector type the function is declared to return, which says of
/// what it returns what an instruction that takes a value says of it.
pub(crate) fn infer_types(f: &mut Func, returned: Option<RvvTy>) {
    if f.vec_ty.is_empty() && f.vec_uses.is_empty() {
        return;
    }
    // What the makers say: first of themselves, then of what took their place.
    let mut ty: HashMap<V, RvvTy> = HashMap::new();
    for (&v, &t) in &f.vec_ty {
        if f.res_ro(v) == v {
            ty.insert(v, t);
        }
    }
    for (&v, &t) in &f.vec_ty {
        ty.entry(f.res_ro(v)).or_insert(t);
    }
    // What the users say.
    let mut uses: HashMap<V, Vec<RvvTy>> = HashMap::new();
    for &(inst, k, t) in &f.vec_uses {
        // A call says it of the arguments its prototype declares.
        if f.fwd[inst as usize] != inst || !matches!(f.op(inst), Op::Intrin(_) | Op::IntrinSE(_) | Op::Call) {
            continue;
        }
        if let Some(&a) = f.args(inst).get(k as usize) {
            if a != NOV {
                uses.entry(f.res_ro(a)).or_default().push(t);
            }
        }
    }
    if let Some(t) = returned {
        for b in &f.blocks {
            if let Term::Ret(v, _, _) = b.term {
                if v != NOV {
                    uses.entry(f.res_ro(v)).or_default().push(t);
                }
            }
        }
    }
    let shape = |t: &RvvTy| (t.kind == RvvKind::Bool, t.sew, t.lmul, t.fields);
    for (v, us) in &uses {
        match ty.get_mut(v) {
            Some(t) => {
                // The maker gives the shape; a maker that only moves elements, or one
                // that does not care about the sign, leaves the kind to the uses.
                // A use of the first register of a group on its own (the first element
                // moved out, say) says as much about the elements as one of the group.
                let free = f.vec_moved.contains(v);
                let elem = |x: &RvvTy| (x.kind == RvvKind::Bool, x.sew);
                let same: Vec<&RvvTy> = us.iter().filter(|u| elem(u) == elem(t)).collect();
                if t.kind == RvvKind::Int {
                    if free && same.iter().any(|u| matches!(u.kind, RvvKind::Float | RvvKind::BFloat)) {
                        t.kind = same.iter().find(|u| u.kind != RvvKind::Int).map(|u| u.kind).unwrap_or(t.kind);
                    } else if same.iter().any(|u| u.kind == RvvKind::Uint) {
                        t.kind = RvvKind::Uint;
                    }
                }
            }
            None => {
                let first = us[0];
                if us.iter().all(|u| shape(u) == shape(&first)) {
                    let kind = us
                        .iter()
                        .map(|u| u.kind)
                        .find(|k| *k != RvvKind::Int)
                        .unwrap_or(first.kind);
                    ty.insert(*v, RvvTy { kind, ..first });
                }
            }
        }
    }
    // What an instruction that does not care about the sign makes of unsigned
    // elements is unsigned.
    for _ in 0..4 {
        let mut changed = false;
        for &inst in &f.vec_free {
            if f.fwd[inst as usize] != inst || !matches!(f.op(inst), Op::Intrin(_) | Op::IntrinSE(_)) {
                continue;
            }
            let Some(t) = ty.get(&inst).copied() else { continue };
            if t.kind != RvvKind::Int {
                continue;
            }
            let ins: Vec<RvvTy> = f
                .args(inst)
                .iter()
                .filter(|&&a| a != NOV)
                .filter_map(|&a| ty.get(&f.res_ro(a)).copied())
                .filter(|a| shape(a) == shape(&t))
                .collect();
            if !ins.is_empty() && ins.iter().all(|a| a.kind == RvvKind::Uint) {
                ty.insert(inst, RvvTy { kind: RvvKind::Uint, ..t });
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // What is carried around a loop or joined is of the type of what goes in; and
    // what goes in from an instruction that only moves elements is of the kind the
    // joined value turns out to be.
    for _ in 0..4 {
        let mut changed = false;
        for b in &f.blocks {
            for &v in &b.insts {
                if f.op(v) != Op::Phi {
                    continue;
                }
                let ins: Vec<(V, RvvTy)> = f
                    .args(v)
                    .iter()
                    .filter(|&&a| a != NOV && a != v)
                    .filter_map(|&a| ty.get(&f.res_ro(a)).map(|t| (f.res_ro(a), *t)))
                    .collect();
                let Some(&(_, first)) = ins.first() else { continue };
                if !ins.iter().all(|(_, t)| shape(t) == shape(&first)) {
                    continue;
                }
                let kind = ty
                    .get(&v)
                    .map(|t| t.kind)
                    .into_iter()
                    .chain(ins.iter().map(|(_, t)| t.kind))
                    .find(|k| *k != RvvKind::Int)
                    .unwrap_or(first.kind);
                let joined = RvvTy { kind, ..first };
                if ty.get(&v).map(|t| shape(t) == shape(&joined)).unwrap_or(true) && ty.get(&v) != Some(&joined) {
                    ty.insert(v, joined);
                    changed = true;
                }
                for (a, t) in ins {
                    if t.kind == RvvKind::Int && kind != RvvKind::Int && f.vec_moved.contains(&a) {
                        ty.insert(a, RvvTy { kind, ..t });
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    f.vec_ty = ty;
}

/// The vector type a type of the debug information is, if it is one: found by the
/// names compilers give these types, through typedefs.
pub(crate) fn rvv_type(types: &TypeTable, mut id: TypeId) -> Option<RvvTy> {
    for _ in 0..16 {
        match types.get(id) {
            Type::Typedef { name, to } => {
                if let Some(t) = RvvTy::parse(name) {
                    return Some(t);
                }
                id = *to;
            }
            Type::Qualified { to, .. } => id = *to,
            // What one compiler describes a tuple as.
            Type::Struct { name, .. } => return RvvTy::parse(name).filter(|t| name.starts_with("__rvv_") && t.fields > 1),
            _ => return None,
        }
    }
    None
}

/// Where the calling convention puts vector arguments of these types, in order: the
/// first register of each, or `None` for one that is passed by reference because no
/// registers are left for it. The first mask goes to `v0`; everything else to the
/// lowest free registers of `v8` to `v23` that start at a multiple of its group size.
pub(crate) fn arg_registers(tys: &[RvvTy]) -> Vec<Option<u8>> {
    let mut used = [false; 32];
    let mut mask_taken = false;
    let mut out = Vec::with_capacity(tys.len());
    for t in tys {
        if t.kind == RvvKind::Bool && !mask_taken {
            mask_taken = true;
            out.push(Some(0));
            continue;
        }
        let (group, total) = (t.group() as usize, t.registers() as usize);
        let place = (8..24usize)
            .filter(|r| r % group == 0 && r + total <= 24)
            .find(|&r| (r..r + total).all(|k| !used[k]));
        if let Some(r) = place {
            for u in used.iter_mut().skip(r).take(total) {
                *u = true;
            }
        }
        out.push(place.map(|r| r as u8));
    }
    out
}

/// The register a value of this type is returned in: like a first argument.
pub(crate) fn ret_register(t: &RvvTy) -> u8 {
    if t.kind == RvvKind::Bool {
        0
    } else {
        8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip() {
        for n in [
            "vint32m1_t", "vuint8mf8_t", "vfloat16m2_t", "vbool32_t", "vint32m1x2_t", "vfloat64m8_t", "vbfloat16mf4_t",
            "vuint64m2x4_t", "vbool1_t",
        ] {
            let t = RvvTy::parse(n).unwrap_or_else(|| panic!("{n}"));
            assert_eq!(t.name(), n);
            assert_eq!(RvvTy::parse(&format!("__rvv_{}", &n[1..])), Some(t));
        }
        for n in ["vint32_t", "vint7m1_t", "vint32m3_t", "vint32mf1_t", "vbool3_t", "size_t", "vint32m1x9_t", "v_t"] {
            assert_eq!(RvvTy::parse(n), None, "{n}");
        }
        let t = RvvTy::parse("vint32m2x3_t").unwrap();
        assert_eq!((t.group(), t.registers()), (2, 6));
        assert_eq!(RvvTy::parse("vint8mf4_t").unwrap().registers(), 1);
    }

    #[test]
    fn arguments_go_to_the_lowest_free_aligned_registers() {
        let t = |n: &str| RvvTy::parse(n).unwrap();
        // The example of the calling convention: the search starts over at v8.
        assert_eq!(
            arg_registers(&[t("vint32m1_t"), t("vint32m2_t"), t("vint32m1_t")]),
            vec![Some(8), Some(10), Some(9)]
        );
        // The first mask is v0, the second an argument like the others.
        assert_eq!(
            arg_registers(&[t("vint32m1_t"), t("vint64m4_t"), t("vint32m1_t"), t("vbool16_t"), t("vbool16_t")]),
            vec![Some(8), Some(12), Some(9), Some(0), Some(10)]
        );
        // Three groups of eight do not fit in sixteen registers.
        assert_eq!(
            arg_registers(&[t("vfloat64m8_t"), t("vfloat64m8_t"), t("vfloat64m8_t"), t("vint8m1_t")]),
            vec![Some(8), Some(16), None, None]
        );
        assert_eq!(arg_registers(&[t("vint32m2x3_t"), t("vint32m1_t")]), vec![Some(8), Some(14)]);
        assert_eq!(ret_register(&t("vbool8_t")), 0);
        assert_eq!(ret_register(&t("vint8m8_t")), 8);
    }
}
