//! Stack-slot promotion: direct loads/stores at fixed offsets from the entry stack
//! pointer become SSA locations unless their address may escape.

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
                        unknown && !f.syscalls.contains(&v),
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
