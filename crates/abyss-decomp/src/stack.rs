//! Stack-slot promotion: direct loads/stores at fixed offsets from the entry stack
//! pointer become SSA locations unless their address may escape.
//!
//! A RISC-V frame that holds vectors has a part laid out in lengths of a vector
//! register (`vlenb`, which the code reads from the machine): a place there is an
//! offset plus a multiple of that length. The vectors saved there, whole registers or
//! all the elements of a type, become locations as well, so that what is saved in
//! front of a call and loaded after it is one value.

use crate::ir::*;
use crate::lift::abi;
use crate::Arch;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default)]
struct Acc {
    tys: Vec<Ty>,
    loads: u32,
    stores: u32,
}

/// The accesses to one vector slot (instruction, whether it stores) and their shapes.
type VectorUses = (Vec<(V, bool)>, Vec<Shape>);
/// The accesses to one scalar slot in the vector part of a frame, and their types.
type ScalarUses = (Vec<V>, Vec<Ty>);

/// What a vector load or store moves, as far as a slot is concerned.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Shape {
    /// That many whole registers (`vs2r.v`, `vl2re8.v`).
    Whole(u8),
    /// Every element there is of one element width and register group (`vse32.v`
    /// under `e32, m1` with the vector length at its maximum).
    All(u8, i8),
}

impl Shape {
    fn registers(self) -> u8 {
        match self {
            Shape::Whole(n) => n,
            Shape::All(_, lmul) => 1 << lmul.clamp(0, 3),
        }
    }
}

/// A leading decimal number and what follows it.
fn number(s: &str) -> Option<(u32, &str)> {
    let n = s.chars().take_while(|c| c.is_ascii_digit()).count();
    Some((s[..n].parse().ok()?, &s[n..]))
}

/// `vl` is what a `vsetvli` returns that asks for as many elements as there are:
/// (element bits, register group as a power of two) of its type.
fn vlmax_type(f: &Func, vl: V) -> Option<(u32, i8)> {
    let Op::Intrin(n) = f.op(vl) else { return None };
    let ty = f.strs[n as usize].strip_prefix("vsetvli_")?;
    if f.args(vl).len() != 1 || f.cst(f.arg(vl, 0)) != Some(u64::MAX) {
        return None;
    }
    let mut it = ty.split('_');
    let sew: u32 = it.next()?.strip_prefix('e')?.parse().ok()?;
    let lmul = match it.next()? {
        "m1" => 0,
        "m2" => 1,
        "m4" => 2,
        "m8" => 3,
        "mf2" => -1,
        "mf4" => -2,
        "mf8" => -3,
        _ => return None,
    };
    Some((sew, lmul))
}

/// The operand that is the address in a load or store of whole vector registers
/// (`vs1r_v(value, address)`, `vl2re8_v(address)`), by the name of the operation.
pub(crate) fn whole_register_address(name: &str) -> Option<usize> {
    if let Some((_, "r_v")) = name.strip_prefix("vs").and_then(number) {
        return Some(1);
    }
    let (_, rest) = name.strip_prefix("vl").and_then(number)?;
    matches!(rest.strip_prefix("re").and_then(number), Some((_, "_v"))).then_some(0)
}

/// A vector load or store that moves one whole value: (what, whether it stores, which
/// operand is the address).
fn vector_access(f: &Func, v: V) -> Option<(Shape, bool, usize)> {
    let Op::IntrinSE(n) = f.op(v) else { return None };
    let name = f.strs[n as usize].as_str();
    let args = f.args(v);
    // vs<N>r_v(value, address); vl<N>re<W>_v(address)
    if let Some((n, "r_v")) = name.strip_prefix("vs").and_then(number) {
        return (args.len() == 2 && n <= 8).then_some((Shape::Whole(n as u8), true, 1));
    }
    if let Some((n, rest)) = name.strip_prefix("vl").and_then(number) {
        if let Some((_, "_v")) = rest.strip_prefix("re").and_then(number) {
            return (args.len() == 1 && n <= 8).then_some((Shape::Whole(n as u8), false, 0));
        }
    }
    // vse<W>_v(value, address, vl); vle<W>_v(address, vl): all the elements of a type
    // whose elements are that wide.
    let (store, rest) = match (name.strip_prefix("vse"), name.strip_prefix("vle")) {
        (Some(r), _) => (true, r),
        (_, Some(r)) => (false, r),
        _ => return None,
    };
    let (w, "_v") = number(rest)? else { return None };
    if args.len() != 2 + store as usize {
        return None;
    }
    let (sew, lmul) = vlmax_type(f, *args.last()?)?;
    (sew == w).then_some((Shape::All(w as u8, lmul), store, store as usize))
}

/// The slots in the part of a RISC-V frame that is laid out in lengths of a vector
/// register. Runs after the slots at fixed offsets are locations: unoptimized code
/// keeps the addresses of its vectors in such slots.
///
/// `extents`: the objects debug information knows there, as (offset, lengths of a
/// vector register on top, bytes, vector registers).
pub(crate) fn promote_vectors(f: &mut Func, extents: &[(i64, i64, i64, i64)], func_start: u64) -> bool {
    let done = promote_scaled(f, extents);
    if done {
        crate::ssa::construct(f, func_start);
    }
    done
}

fn promote_scaled(f: &mut Func, extents: &[(i64, i64, i64, i64)]) -> bool {
    // A vector register is at least this many bytes long.
    const VLENB_MIN: i64 = 4;
    let n = f.insts.len();
    let mut place: Vec<Option<Option<(i64, i64)>>> = vec![None; n];
    let mut at = |f: &Func, v: V| -> Option<(i64, i64)> {
        if v == NOV || f.ty(v) != Ty::I64 {
            return None;
        }
        *place[v as usize].get_or_insert_with(|| match f.op(v) {
            Op::VStackAddr(o, k) => Some((o as i64, k as i64)),
            Op::Add | Op::Sub => crate::opt::frame_address(f, v).filter(|p| p.1 != 0),
            _ => None,
        })
    };
    // Vector slots by place: the accesses (instruction, is store) and their shapes.
    let mut vecs: BTreeMap<(i64, i64), VectorUses> = BTreeMap::new();
    // Scalars there: (place, bytes) -> accesses and their types.
    let mut scalars: BTreeMap<(i64, i64, u8), ScalarUses> = BTreeMap::new();
    // Places whose address goes somewhere else, and places that hold what a register
    // had on entry: a register saved for the caller.
    let mut escapes: Vec<(i64, i64)> = Vec::new();
    let mut protected: Vec<(i64, i64)> = Vec::new();
    let saved = abi(Arch::Riscv64).callee_saved;
    for bi in 0..f.blocks.len() {
        for &v in &f.blocks[bi].insts {
            let op = f.insts[v as usize].op;
            let args = f.insts[v as usize].args.as_slice().to_vec();
            for (k, &a) in args.iter().enumerate() {
                let Some(p) = at(f, a) else { continue };
                match (op, k) {
                    (Op::Load, 0) => {
                        let ty = f.ty(v);
                        let e = scalars.entry((p.0, p.1, ty.bytes() as u8)).or_default();
                        e.0.push(v);
                        if !e.1.contains(&ty) {
                            e.1.push(ty);
                        }
                    }
                    (Op::Store, 0) => {
                        let ty = f.ty(args[1]);
                        let e = scalars.entry((p.0, p.1, ty.bytes() as u8)).or_default();
                        e.0.push(v);
                        if !e.1.contains(&ty) {
                            e.1.push(ty);
                        }
                        if matches!(f.op(args[1]), Op::Init(l) if l == 1 || saved.contains(&l)) {
                            protected.push(p);
                        }
                    }
                    // Arithmetic on the way to another place in the frame.
                    (Op::Add | Op::Sub, _) if f.ty(v) == Ty::I64 => {
                        if crate::opt::frame_address(f, v).is_none() {
                            escapes.push(p);
                        }
                    }
                    _ => match vector_access(f, v) {
                        Some((shape, store, addr)) if addr == k => {
                            let e = vecs.entry(p).or_default();
                            e.0.push((v, store));
                            if !e.1.contains(&shape) {
                                e.1.push(shape);
                            }
                            // v1 to v7 and v24 to v31, for a function that takes vectors.
                            let kept = |l: u32| (LOC_XREG + 1..LOC_XREG + 8).contains(&l) || (LOC_XREG + 24..LOC_XREG + 32).contains(&l);
                            if store && matches!(f.op(args[0]), Op::Init(l) if kept(l)) {
                                protected.push(p);
                            }
                        }
                        _ => escapes.push(p),
                    },
                }
            }
        }
        for u in f.term_uses(bi as B) {
            if let Some(p) = at(f, u) {
                escapes.push(p);
            }
        }
    }
    if vecs.is_empty() && scalars.is_empty() {
        return false;
    }
    escapes.sort_unstable();
    escapes.dedup();
    // Every place that is accessed, as the bytes it covers: from `off + vk * L` for
    // `bytes + regs * L` bytes, where L is the length of a vector register. A place
    // becomes a location when it is always accessed the same way and is clear of
    // every other place, whatever L is.
    #[derive(Clone, Copy, PartialEq)]
    struct Region {
        off: i64,
        vk: i64,
        bytes: i64,
        regs: i64,
    }
    // `a` ends where `b` begins or before, for every L from the least there is up:
    // the difference grows or shrinks with L by the multiples, so it has to hold at
    // the least L and must not shrink.
    fn below(a: &Region, b: &Region) -> bool {
        let d = b.vk - a.vk - a.regs;
        let gap = a.off + a.bytes - b.off;
        d >= 0 && d * VLENB_MIN >= gap
    }
    // The first element of a saved vector, loaded as a scalar from where the vector
    // was saved (what compilers make of `vmv.x.s` and `vfmv.f.s` of a vector that is
    // in the frame at the time): part of the vector, not a place of its own. Only
    // where every vector stored there is known to have elements that wide.
    let mut firsts: HashSet<(i64, i64, u8)> = HashSet::new();
    for (&(off, vk, bytes), (accesses, tys)) in &scalars {
        let Some((uses, shapes)) = vecs.get(&(off, vk)) else { continue };
        let [ty] = tys[..] else { continue };
        if shapes.len() != 1 || !accesses.iter().all(|&a| f.op(a) == Op::Load) {
            continue;
        }
        let bits = bytes as u32 * 8;
        let mut stores = uses.iter().filter(|u| u.1).peekable();
        let wide = stores.peek().is_some()
            && stores.all(|&(s, _)| match f.vec_ty.get(&f.res_ro(f.arg(s, 0))) {
                Some(t) if ty.is_float() => t.sew as u32 == bits,
                Some(t) => ty.is_int() && t.sew as u32 >= bits,
                None => false,
            });
        if wide {
            firsts.insert((off, vk, bytes));
        }
    }
    let mut regions: Vec<Region> = Vec::new();
    for (&(off, vk), (_, shapes)) in &vecs {
        let regs = shapes.iter().map(|s| s.registers()).max().unwrap_or(8) as i64;
        regions.push(Region { off, vk, bytes: 0, regs });
    }
    for key in scalars.keys().filter(|k| !firsts.contains(k)) {
        regions.push(Region { off: key.0, vk: key.1, bytes: key.2 as i64, regs: 0 });
    }
    let overlap = |a: &Region, b: &Region| !below(a, b) && !below(b, a);
    let clear = |r: &Region| regions.iter().filter(|o| *o != r).all(|o| !overlap(r, o));
    // What a pointer made from an address that went somewhere else may reach. Where
    // debug information knows the object the address is in, that object.
    let known: Vec<Region> = extents
        .iter()
        .map(|&(off, vk, bytes, regs)| Region { off, vk, bytes, regs })
        .collect();
    // `(o, k)` is in `x` whatever L is.
    let inside = |o: i64, k: i64, x: &Region| {
        let (d0, g0) = (k - x.vk, o - x.off);
        let (d1, g1) = (x.vk + x.regs - k, x.off + x.bytes - o);
        d0 >= 0 && g0 + d0 * VLENB_MIN >= 0 && d1 >= 0 && g1 + d1 * VLENB_MIN > 0
    };
    let point = |o: i64, k: i64| Region { off: o, vk: k, bytes: 0, regs: 0 };
    let mut taints: Vec<Region> = Vec::new();
    // Otherwise the object is not known. It goes up from the address, and no further
    // than the next thing that is known not to be part of it: an object of debug
    // information, or a register saved for the caller.
    let mut open: Vec<((i64, i64), Vec<Region>)> = Vec::new();
    for &(o, k) in &escapes {
        if let Some(x) = known.iter().find(|x| inside(o, k, x)) {
            taints.push(*x);
            continue;
        }
        let here = Region { off: o, vk: k, bytes: 1, regs: 0 };
        let bounds: Vec<Region> = known
            .iter()
            .map(|x| point(x.off, x.vk))
            .chain(protected.iter().map(|&(po, pk)| point(po, pk)))
            .filter(|b| below(&here, b))
            .collect();
        open.push(((o, k), bounds));
    }
    let tainted = |r: &Region| {
        taints.iter().any(|t| overlap(t, r))
            || open.iter().any(|((o, k), bounds)| {
                let start = point(r.off, r.vk);
                if bounds.iter().any(|b| below(b, &start)) {
                    return false;
                }
                if r.regs > 0 {
                    // Vectors are objects of their own: only the registers of a
                    // value that starts at the address (a tuple has up to eight), or
                    // one that the address points into.
                    (r.off == *o && r.vk >= *k && r.vk < *k + 8) || (overlap(r, &point(*o, *k)) && !below(&point(*o, *k), r))
                } else {
                    !below(r, &point(*o, *k))
                }
            })
    };
    let mut loc_of: HashMap<(i64, i64), u32> = HashMap::new();
    for (&(off, vk), (_, shapes)) in &vecs {
        let [shape] = shapes[..] else { continue };
        let regs = shape.registers();
        let r = Region { off, vk, bytes: 0, regs: regs as i64 };
        if !clear(&r) || tainted(&r) {
            continue;
        }
        f.slots.push(Slot {
            off,
            size: regs,
            ty: Ty::VScal,
            vk,
        });
        loc_of.insert((off, vk), LOC_SLOT + (f.slots.len() - 1) as u32);
    }
    let mut sloc: HashMap<(i64, i64, u8), u32> = HashMap::new();
    for (k, (_, tys)) in &scalars {
        let ty = match (tys.as_slice(), k.2) {
            ([t], _) => *t,
            (_, 1) => Ty::I8,
            (_, 2) => Ty::I16,
            (_, 4) => Ty::I32,
            (_, 8) => Ty::I64,
            _ => continue,
        };
        let r = Region { off: k.0, vk: k.1, bytes: k.2 as i64, regs: 0 };
        if ty.is_vec() || firsts.contains(k) || !clear(&r) || tainted(&r) {
            continue;
        }
        f.slots.push(Slot {
            off: k.0,
            size: k.2,
            ty,
            vk: k.1,
        });
        sloc.insert(*k, LOC_SLOT + (f.slots.len() - 1) as u32);
    }
    if loc_of.is_empty() && sloc.is_empty() {
        return false;
    }
    // Arguments passed in memory to a callee nothing says the arguments of: what a
    // block stores where the stack pointer is at the call, in front of it, and nothing
    // loads. (From a frame without vectors `promote` finds them the same way.)
    let mut passed: Vec<(V, Vec<u32>)> = Vec::new();
    for bi in 0..f.blocks.len() {
        let mut stored: HashMap<(i64, i64), V> = HashMap::new();
        for &v in &f.blocks[bi].insts {
            match f.op(v) {
                Op::Store => {
                    let (a, val) = (f.arg(v, 0), f.arg(v, 1));
                    if let (Some(p), 8) = (at(f, a), f.ty(val).bytes()) {
                        stored.insert(p, val);
                    }
                }
                Op::Call => {
                    let info = f.calls.get(&v).cloned().unwrap_or_default();
                    let unknown = info.sig.as_ref().map(|s| s.variadic).unwrap_or(true);
                    let sp = info.sp_off.filter(|_| info.pruned && unknown && info.sp_vk != 0 && !f.syscalls.contains(&v));
                    let mut locs: Vec<u32> = Vec::new();
                    for k in 0..16i64 {
                        let Some(s) = sp else { break };
                        let key = (s + 8 * k, info.sp_vk, 8u8);
                        let (Some(&loc), Some(&sv)) = (sloc.get(&key), stored.get(&(key.0, key.1))) else { break };
                        let loaded = scalars.get(&key).map(|u| u.0.iter().any(|&x| f.op(x) == Op::Load)).unwrap_or(true);
                        if loaded || protected.contains(&(key.0, key.1)) {
                            break;
                        }
                        // What a register had on entry is an argument only when it
                        // came in as one.
                        if matches!(f.op(sv), Op::Init(l) if !(10..18).contains(&l)) {
                            break;
                        }
                        locs.push(loc);
                    }
                    if !locs.is_empty() {
                        passed.push((v, locs));
                    }
                    stored.clear();
                }
                _ => {}
            }
        }
    }
    for (key, (accesses, _)) in &vecs {
        let Some(&loc) = loc_of.get(key) else { continue };
        for &(v, store) in accesses {
            if store {
                let val = f.arg(v, 0);
                f.insts[v as usize].op = Op::Set(loc);
                f.insts[v as usize].ty = Ty::VScal;
                f.insts[v as usize].args = Args::new(&[val]);
            } else {
                f.insts[v as usize].op = Op::Get(loc);
                f.insts[v as usize].args = Args::new(&[]);
            }
        }
    }
    let mut before: HashMap<V, Vec<V>> = HashMap::new();
    for (call, locs) in passed {
        let mut args = f.args(call).to_vec();
        for loc in locs {
            let g = f.add(Op::Get(loc), f.loc_ty(loc), &[], f.insts[call as usize].addr);
            before.entry(call).or_default().push(g);
            args.push(g);
        }
        f.insts[call as usize].args = Args::from_vec(args);
    }
    // The first element of a vector that is a value now.
    for key in &firsts {
        let Some(&loc) = loc_of.get(&(key.0, key.1)) else { continue };
        for &v in &scalars[key].0 {
            let (ty, addr) = (f.ty(v), f.insts[v as usize].addr);
            let g = f.add(Op::Get(loc), Ty::VScal, &[], addr);
            let pre = before.entry(v).or_default();
            pre.push(g);
            let name = f.intern(if ty.is_float() { "vfmv_f_s" } else { "vmv_x_s" });
            if ty == Ty::I64 {
                f.insts[v as usize].op = Op::Intrin(name);
                f.insts[v as usize].args = Args::new(&[g]);
                continue;
            }
            let x = f.add(Op::Intrin(name), if ty.is_float() { Ty::Vec } else { Ty::I64 }, &[g], addr);
            before.entry(v).or_default().push(x);
            if ty.is_float() {
                // The elements of what is saved there are floats that wide.
                let t = crate::rvvty::RvvTy { kind: crate::rvvty::RvvKind::Float, sew: key.2 * 8, lmul: 0, fields: 1 };
                f.vec_uses.push((x, 0, t));
            }
            f.insts[v as usize].op = if ty.is_float() { Op::VecTo } else { Op::Trunc };
            f.insts[v as usize].args = Args::new(&[x]);
        }
    }
    for (key, (accesses, _)) in &scalars {
        let Some(&loc) = sloc.get(key) else { continue };
        let st = f.loc_ty(loc);
        for &v in accesses {
            if f.op(v) == Op::Load {
                if f.ty(v) == st {
                    f.insts[v as usize].op = Op::Get(loc);
                    f.insts[v as usize].args = Args::new(&[]);
                } else {
                    let g = f.add(Op::Get(loc), st, &[], f.insts[v as usize].addr);
                    before.entry(v).or_default().push(g);
                    f.insts[v as usize].op = Op::Bitcast;
                    f.insts[v as usize].args = Args::new(&[g]);
                }
            } else {
                let val = f.arg(v, 1);
                let val = if f.ty(val) == st {
                    val
                } else {
                    let b = f.add(Op::Bitcast, st, &[val], f.insts[v as usize].addr);
                    before.entry(v).or_default().push(b);
                    b
                };
                f.insts[v as usize].op = Op::Set(loc);
                f.insts[v as usize].ty = st;
                f.insts[v as usize].args = Args::new(&[val]);
            }
        }
    }
    if !before.is_empty() {
        for bi in 0..f.blocks.len() {
            let list = std::mem::take(&mut f.blocks[bi].insts);
            let mut out = Vec::with_capacity(list.len() + 1);
            for v in list {
                if let Some(p) = before.get(&v) {
                    out.extend_from_slice(p);
                }
                out.push(v);
            }
            f.blocks[bi].insts = out;
        }
    }
    true
}

/// `extents`: known stack objects from debug info as `[lo, hi)` offset ranges.
pub(crate) fn promote(
    f: &mut Func,
    arch: Arch,
    extents: &[(i64, i64)],
    func_start: u64,
) {
    let abi = abi(arch);
    let mut acc: BTreeMap<(i64, u8), Acc> = BTreeMap::new();
    let mut escapes: Vec<i64> = Vec::new();
    let mut protected: Vec<i64> = Vec::new();
    for bi in 0..f.blocks.len() {
        for &v in &f.blocks[bi].insts {
            let op = f.insts[v as usize].op;
            let args = f.insts[v as usize].args.as_slice();
            for (k, &a) in args.iter().enumerate() {
                if a == NOV {
                    continue;
                }
                let Op::StackAddr(o) = f.insts[a as usize].op else {
                    continue;
                };
                match (op, k) {
                    (Op::Load, 0) => {
                        let ty = f.insts[v as usize].ty;
                        let e = acc.entry((o, ty.bytes() as u8)).or_default();
                        e.loads += 1;
                        if !e.tys.contains(&ty) {
                            e.tys.push(ty);
                        }
                    }
                    (Op::Store, 0) => {
                        let val = args[1];
                        let ty = f.insts[val as usize].ty;
                        let e = acc.entry((o, ty.bytes() as u8)).or_default();
                        e.stores += 1;
                        if !e.tys.contains(&ty) {
                            e.tys.push(ty);
                        }
                        if let Op::Init(l) = f.insts[val as usize].op {
                            if abi.callee_saved.contains(&l) || (arch == Arch::Riscv64 && l == 1) {
                                protected.push(o);
                            }
                        }
                    }
                    _ => escapes.push(o),
                }
            }
        }
        for u in f.term_uses(bi as B) {
            if let Op::StackAddr(o) = f.insts[u as usize].op {
                escapes.push(o);
            }
        }
    }
    escapes.sort_unstable();
    escapes.dedup();
    protected.sort_unstable();
    protected.dedup();
    // Tainted ranges: everything a pointer derived from an escaped address may reach.
    let mut taints: Vec<(i64, i64)> = Vec::new();
    for &o in &escapes {
        if let Some(&(lo, hi)) = extents.iter().find(|&&(lo, hi)| o >= lo && o < hi) {
            taints.push((lo, hi));
            continue;
        }
        let mut hi = if o < 0 { 0 } else { i64::MAX };
        if let Some(&p) = protected.iter().find(|&&p| p > o) {
            hi = hi.min(p);
        }
        // A known object above the escaped address also bounds it.
        if let Some(&(lo, _)) = extents
            .iter()
            .filter(|&&(lo, _)| lo > o)
            .min_by_key(|&&(lo, _)| lo)
        {
            hi = hi.min(lo);
        }
        taints.push((o, hi));
    }
    let tainted = |o: i64, size: i64| taints.iter().any(|&(lo, hi)| o < hi && o + size > lo);
    // Overlap between differently shaped accesses blocks promotion of all involved.
    let keys: Vec<(i64, u8)> = acc.keys().copied().collect();
    let mut bad: HashSet<(i64, u8)> = HashSet::new();
    for i in 0..keys.len() {
        let end = keys[i].0 + keys[i].1 as i64;
        let mut j = i + 1;
        while j < keys.len() && keys[j].0 < end {
            bad.insert(keys[i]);
            bad.insert(keys[j]);
            j += 1;
        }
    }
    let mut loc_of: HashMap<(i64, u8), u32> = HashMap::new();
    for (&k, a) in &acc {
        if bad.contains(&k) || tainted(k.0, k.1 as i64) {
            continue;
        }
        let float = a.tys.iter().copied().find(|t| t.is_float());
        let ty = if a.tys.len() == 1 {
            a.tys[0]
        } else if let (Some(ft), true) = (float, a.tys.iter().all(|t| t.is_float() || t.is_int())) {
            // A float variable that is also touched as raw bits (zero-initialised
            // through an integer register, say): keep it a float.
            ft
        } else {
            match k.1 {
                1 => Ty::I8,
                2 => Ty::I16,
                4 => Ty::I32,
                8 => Ty::I64,
                _ => continue,
            }
        };
        f.slots.push(Slot {
            off: k.0,
            size: k.1,
            ty,
            vk: 0,
        });
        loc_of.insert(k, LOC_SLOT + (f.slots.len() - 1) as u32);
    }
    if loc_of.is_empty() {
        return;
    }
    // Rewrite accesses; attach outgoing stack arguments to calls of unknown prototype.
    for bi in 0..f.blocks.len() {
        let list = std::mem::take(&mut f.blocks[bi].insts);
        let mut out: Vec<V> = Vec::with_capacity(list.len());
        let mut stored: HashMap<i64, V> = HashMap::new();
        for v in list {
            let op = f.insts[v as usize].op;
            match op {
                Op::Load => {
                    let a = f.arg(v, 0);
                    if let Op::StackAddr(o) = f.op(a) {
                        let ty = f.ty(v);
                        if let Some(&loc) = loc_of.get(&(o, ty.bytes() as u8)) {
                            let st = f.loc_ty(loc);
                            if st == ty {
                                f.insts[v as usize].op = Op::Get(loc);
                                f.insts[v as usize].args = Args::new(&[]);
                            } else {
                                let g = f.add(Op::Get(loc), st, &[], f.insts[v as usize].addr);
                                out.push(g);
                                f.insts[v as usize].op = Op::Bitcast;
                                f.insts[v as usize].args = Args::new(&[g]);
                            }
                        }
                    }
                    out.push(v);
                }
                Op::Store => {
                    let (a, val) = (f.arg(v, 0), f.arg(v, 1));
                    if let Op::StackAddr(o) = f.op(a) {
                        let ty = f.ty(val);
                        if let Some(&loc) = loc_of.get(&(o, ty.bytes() as u8)) {
                            let st = f.loc_ty(loc);
                            let val = if st == ty {
                                val
                            } else {
                                let b = f.add(Op::Bitcast, st, &[val], f.insts[v as usize].addr);
                                out.push(b);
                                b
                            };
                            f.insts[v as usize].op = Op::Set(loc);
                            f.insts[v as usize].ty = st;
                            f.insts[v as usize].args = Args::new(&[val]);
                            stored.insert(o, val);
                        }
                    }
                    out.push(v);
                }
                Op::Call => {
                    let info = f.calls.get(&v).cloned().unwrap_or_default();
                    let unknown = info.sig.as_ref().map(|s| s.variadic).unwrap_or(true);
                    if let (true, true, Some(s)) = (
                        info.pruned,
                        unknown && !f.syscalls.contains(&v) && info.sp_vk == 0,
                        info.sp_off,
                    ) {
                        let mut extra: Vec<V> = Vec::new();
                        for k in 0..16i64 {
                            let key = (s + 8 * k, 8u8);
                            let Some(&loc) = loc_of.get(&key) else { break };
                            let Some(&sv) = stored.get(&key.0) else { break };
                            if acc.get(&key).map(|a| a.loads).unwrap_or(1) != 0
                                || protected.contains(&key.0)
                            {
                                break;
                            }
                            // Saved registers and alignment pushes are not arguments.
                            if let Op::Init(l) = f.op(sv) {
                                if !abi.int_args.contains(&l) {
                                    break;
                                }
                            }
                            let st = f.loc_ty(loc);
                            let g = f.add(Op::Get(loc), st, &[], f.insts[v as usize].addr);
                            out.push(g);
                            extra.push(g);
                        }
                        if !extra.is_empty() {
                            let mut args = f.args(v).to_vec();
                            args.extend(extra);
                            f.insts[v as usize].args = Args::from_vec(args);
                        }
                    }
                    stored.clear();
                    out.push(v);
                }
                _ => out.push(v),
            }
        }
        f.blocks[bi].insts = out;
    }
    crate::ssa::construct(f, func_start);
}
