//! Call-site argument recovery and return-value analysis on SSA form.

use crate::ir::*;
use crate::lift::{abi, scalar_of};
use crate::lift_rvv::{is_arg_loc, ARG_REGS, VRET};
use crate::peek::Peek;
use crate::rvvty::{arg_registers, rvv_type, RvvTy};
use crate::types::*;
use crate::Arch;
use std::collections::{HashMap, HashSet};

/// How a prototype's parameter is passed.
#[derive(Clone, Copy)]
enum Passed {
    /// In an integer or float register, or on the stack.
    Scalar(Ty),
    /// RISC-V: in vector registers, or (`false`) by reference when none were left.
    Vector(bool),
}

/// What the function returns, as far as we can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct RetInfo {
    /// `None`: nothing (void).
    pub ty: Option<Ty>,
    /// RISC-V: the vector type of what is returned, where every return agrees on it.
    pub vty: Option<RvvTy>,
}

/// RISC-V: the vector type every return of the function returns, once the values have
/// their types.
pub(crate) fn returned_vector_type(f: &Func) -> Option<RvvTy> {
    let mut found: Option<RvvTy> = None;
    for b in &f.blocks {
        let Term::Ret(v, _, _) = b.term else { continue };
        let t = *f.vec_ty.get(&f.res_ro(v))?;
        match found {
            None => found = Some(t),
            Some(x) if x == t => {}
            _ => return None,
        }
    }
    found
}

struct Ctx<'a> {
    f: &'a Func,
    /// RISC-V: the places in the frame where the function saves whole vector registers.
    spills: &'a HashSet<(i64, i64)>,
    believed: HashMap<u32, bool>,
    arg_locs: Vec<u32>,
    def_block: &'a [u32],
    ret_loc: u32,
    fret_loc: u32,
}

impl<'a> Ctx<'a> {
    /// Could `v` be a value deliberately placed in an argument register?
    fn plausible(&self, v: V, seen: &mut Vec<V>) -> bool {
        // The address of a place where the function saves a vector is what is left of
        // saving one there before the call.
        if !self.spills.is_empty() && matches!(self.f.op(v), Op::Add | Op::Sub | Op::VStackAddr(..)) {
            if let Some(p) = crate::opt::frame_address(self.f, v) {
                if self.spills.contains(&p) {
                    return false;
                }
            }
        }
        self.possible(v, seen)
    }

    /// Could `v` be an argument at all, if something says that the callee takes one
    /// in that register?
    fn possible(&self, v: V, seen: &mut Vec<V>) -> bool {
        match self.f.op(v) {
            Op::Clobber(_) | Op::Undef | Op::Nop => false,
            Op::Init(l) => self.arg_locs.contains(&l),
            Op::Phi => {
                if seen.contains(&v) {
                    return true;
                }
                if seen.len() > 24 {
                    return false;
                }
                seen.push(v);
                self.f
                    .args(v)
                    .to_vec()
                    .iter()
                    .all(|&a| a != NOV && self.possible(a, seen))
            }
            _ => true,
        }
    }
    /// Float arguments are scalars: whole-vector loads and packed results sitting in
    /// an xmm register are temporaries, not arguments.
    fn fp_value(&self, v: V, seen: &mut Vec<V>) -> bool {
        match self.f.op(v) {
            Op::VecFrom => self.f.ty(self.f.arg(v, 0)).is_float(),
            Op::Const(0) | Op::Init(_) | Op::RetF => true,
            Op::Phi => {
                if seen.contains(&v) {
                    return true;
                }
                if seen.len() > 24 {
                    return false;
                }
                seen.push(v);
                self.f
                    .args(v)
                    .to_vec()
                    .iter()
                    .all(|&a| a != NOV && self.fp_value(a, seen))
            }
            _ => self.f.ty(v).is_float(),
        }
    }
    /// A value that sits in argument register `loc` without having been put there
    /// for this call: the function's own incoming argument, or what an earlier call
    /// left in a register that doubles as return register.
    fn untouched(&self, v: V, loc: u32, seen: &mut Vec<V>) -> bool {
        let mut c = v;
        for _ in 0..3 {
            match self.f.op(c) {
                Op::Zext | Op::Sext | Op::VecFrom | Op::VecTo | Op::Trunc => c = self.f.arg(c, 0),
                _ => break,
            }
        }
        match self.f.op(c) {
            Op::Init(l) => l == loc,
            Op::Param(i) => self.f.param_home.iter().any(|&(pi, l)| pi == i && l == loc),
            Op::Call => loc == self.ret_loc,
            Op::RetF => loc == self.fret_loc,
            Op::Phi => {
                if seen.contains(&c) {
                    return true;
                }
                if seen.len() > 24 {
                    return false;
                }
                seen.push(c);
                self.f
                    .args(c)
                    .to_vec()
                    .iter()
                    .all(|&a| a != NOV && self.untouched(a, loc, seen))
            }
            _ => false,
        }
    }
    fn is_home(&self, v: V, loc: u32) -> bool {
        let mut c = v;
        for _ in 0..3 {
            match self.f.op(c) {
                Op::Zext | Op::Sext | Op::VecFrom => c = self.f.arg(c, 0),
                _ => break,
            }
        }
        match self.f.op(c) {
            Op::Init(l) => l == loc,
            Op::Param(i) => self.f.param_home.iter().any(|&(pi, l)| pi == i && l == loc),
            _ => false,
        }
    }
    fn real_param(&self, v: V) -> bool {
        let mut c = v;
        for _ in 0..3 {
            match self.f.op(c) {
                Op::Zext | Op::Sext | Op::VecFrom => c = self.f.arg(c, 0),
                _ => break,
            }
        }
        match self.f.op(c) {
            Op::Init(l) => self.believed.get(&l).copied().unwrap_or(false),
            Op::Param(_) => true,
            _ => false,
        }
    }
    /// Number of leading candidates that are arguments. `locs[k]` is the register
    /// candidate `k` lives in; `block` is the call's block.
    fn prefix(&self, cands: &[V], locs: &[u32], tail: bool, block: u32, fp: bool) -> usize {
        let mut hi = 0;
        let mut gap_bad = false;
        for (k, &c) in cands.iter().enumerate() {
            if !self.plausible(c, &mut Vec::new()) || (fp && !self.fp_value(c, &mut Vec::new())) {
                break;
            }
            let home = locs
                .get(k)
                .map(|&l| self.untouched(c, l, &mut Vec::new()))
                .unwrap_or(false);
            if home {
                // Not set up for this call: an argument only if something above it
                // clearly is.
                let own = locs.get(k).map(|&l| self.is_home(c, l)).unwrap_or(false);
                if own && !self.real_param(c) {
                    gap_bad = true;
                }
                continue;
            }
            if gap_bad {
                break;
            }
            // Arguments are set up right before the call. A value computed in some
            // earlier block counts only below one that is (it is more likely a stale
            // temporary left in an argument register).
            let local = self.def_block.get(c as usize).copied() == Some(block);
            if local {
                hi = k + 1;
            }
        }
        if hi == 0 && tail {
            // Pure forwarding wrapper: pass on this function's own parameters.
            let mut n = 0;
            while n < cands.len()
                && locs
                    .get(n)
                    .map(|&l| self.is_home(cands[n], l))
                    .unwrap_or(false)
                && self.real_param(cands[n])
            {
                n += 1;
            }
            return n;
        }
        hi
    }
}

/// Rewrite every call's candidate list into its real argument list.
pub(crate) fn prune_calls(f: &mut Func, arch: Arch, types: &TypeTable, ctx: &dyn crate::Context) {
    let mut peeked: HashMap<u64, Option<Peek>> = HashMap::new();
    let abi = abi(arch);
    let mut arg_locs: Vec<u32> = abi.int_args.to_vec();
    arg_locs.extend(abi.fp_args.iter().map(|r| LOC_FREG + r));
    // Entry values of argument registers count as parameters when something other
    // than a call candidate or a phi looks at them.
    let mut believed: HashMap<u32, bool> = HashMap::new();
    for (bi, b) in f.blocks.iter().enumerate() {
        for &v in &b.insts {
            let op = f.insts[v as usize].op;
            if matches!(op, Op::Call | Op::Phi) {
                continue;
            }
            for &a in f.insts[v as usize].args.as_slice() {
                if a != NOV {
                    if let Op::Init(l) = f.op(a) {
                        believed.insert(l, true);
                    }
                }
            }
        }
        if let Term::Cond(c, _, _) | Term::Switch { idx: c, .. } | Term::IndJump(c) =
            &f.blocks[bi].term
        {
            if let Op::Init(l) = f.op(*c) {
                believed.insert(l, true);
            }
        }
    }
    // RISC-V: where the function saves whole vector registers in its frame.
    let mut spills: HashSet<(i64, i64)> = HashSet::new();
    if arch == Arch::Riscv64 && f.strs.iter().any(|s| s == crate::lift_rv::VLENB) {
        for b in &f.blocks {
            for &v in &b.insts {
                let Op::IntrinSE(n) = f.op(v) else { continue };
                let Some(k) = crate::stack::whole_register_address(&f.strs[n as usize]) else { continue };
                if let Some(p) = f.args(v).get(k).and_then(|&a| crate::opt::frame_address(f, a)) {
                    spills.insert(p);
                }
            }
        }
    }
    // Blocks joined by an unconditional edge with no other way in count as one
    // place for "set up right before the call".
    let nb = f.blocks.len();
    let mut group: Vec<u32> = (0..nb as u32).collect();
    for &b in &f.rpo {
        let preds = &f.blocks[b as usize].preds;
        if preds.len() == 1 && f.blocks[preds[0] as usize].succs().len() == 1 {
            group[b as usize] = group[preds[0] as usize];
        }
    }
    let mut def_block = vec![u32::MAX; f.insts.len()];
    for (bi, b) in f.blocks.iter().enumerate() {
        for &v in &b.insts {
            def_block[v as usize] = group[bi];
        }
    }
    let mut calls: Vec<V> = f
        .calls
        .iter()
        .filter(|(_, i)| !i.pruned)
        .map(|(v, _)| *v)
        .collect();
    calls.sort_unstable();
    // RISC-V: the calls that are seen to return a vector.
    let returns_vector: std::collections::HashSet<V> = if arch == Arch::Riscv64 {
        vector_returning(f, &users_of(f)).into_keys().collect()
    } else {
        Default::default()
    };
    let mut before: HashMap<V, Vec<V>> = HashMap::new();
    for call in calls {
        if f.fwd[call as usize] != call || f.op(call) != Op::Call {
            continue;
        }
        let info = f.calls[&call].clone();
        let args: Vec<V> = f.args(call).to_vec();
        let scalars = 2 + info.nint as usize + info.nfp as usize;
        if args.len() < scalars + info.nvec as usize + info.nvsig as usize {
            continue;
        }
        let target = args[0];
        let sp = args[1];
        let ints = &args[2..2 + info.nint as usize];
        let fps = &args[2 + info.nint as usize..scalars];
        // RISC-V: the registers a vector argument could be in, then the vector
        // arguments a prototype names.
        let vcands = &args[scalars..scalars + info.nvec as usize];
        let vsig = &args[scalars + info.nvec as usize..scalars + info.nvec as usize + info.nvsig as usize];
        let addr = f.insts[call as usize].addr;
        let (sp_off, sp_vk) = match f.op(sp) {
            Op::StackAddr(o) => (Some(o), 0),
            Op::VStackAddr(o, k) => (Some(o as i64), k as i64),
            _ => (None, 0),
        };
        let mut out: Vec<V> = vec![target];
        let mut pre: Vec<V> = Vec::new();
        let (mut ni, mut nf) = (0usize, 0usize);
        let mut by_sig = false;
        // RISC-V: the vector arguments a prototype gives a type, by their place
        // among the arguments of the call.
        let mut declared: Vec<(u8, RvvTy)> = Vec::new();
        if let Some(sig) = &info.sig {
            // All parameters must be scalars (or RISC-V vectors, which have registers
            // of their own) for the ABI assignment to be trusted.
            let vtys: Vec<RvvTy> = if arch == Arch::Riscv64 {
                sig.params
                    .iter()
                    .filter_map(|(_, t)| t.and_then(|t| rvv_type(types, t)))
                    .collect()
            } else {
                Vec::new()
            };
            let mut vregs = arg_registers(&vtys).into_iter();
            let kinds: Option<Vec<Passed>> = sig
                .params
                .iter()
                .map(|(_, t)| {
                    t.and_then(|t| {
                        if arch == Arch::Riscv64 && rvv_type(types, t).is_some() {
                            return Some(Passed::Vector(vregs.next().flatten().is_some()));
                        }
                        scalar_of(types, t)
                            .map(|x| x.0)
                            .or_else(|| {
                                (arch == Arch::X86_64 && crate::lift::is_x87_type(types, t)).then_some(Ty::F80)
                            })
                            .map(Passed::Scalar)
                    })
                })
                .collect();
            if let Some(kinds) = kinds {
                by_sig = true;
                let mut nstack = 0i64;
                let mut nv = 0usize;
                for kind in kinds {
                    let ty = match kind {
                        Passed::Scalar(ty) => ty,
                        Passed::Vector(true) => {
                            if let Some(&v) = vsig.get(nv) {
                                // What is passed there is of the declared type.
                                if let Some(&t) = vtys.get(nv) {
                                    declared.push((out.len() as u8, t));
                                }
                                out.push(v);
                            }
                            nv += 1;
                            continue;
                        }
                        // By reference: its address is an integer argument.
                        Passed::Vector(false) => Ty::I64,
                    };
                    if ty == Ty::F80 {
                        // A `long double` goes in memory, sixteen bytes aligned.
                        nstack += nstack & 1;
                        let k = f.add(Op::Const((nstack * 8) as u64), Ty::I64, &[], addr);
                        let a = f.add(Op::Add, Ty::I64, &[sp, k], addr);
                        let l = f.add(Op::Load, ty, &[a], addr);
                        pre.extend([k, a, l]);
                        out.push(l);
                        nstack += 2;
                        continue;
                    }
                    if ty.is_float() {
                        if nf < fps.len() {
                            let v = f.add(Op::VecTo, ty, &[fps[nf]], addr);
                            pre.push(v);
                            out.push(v);
                            nf += 1;
                            continue;
                        }
                    } else if ni < ints.len() {
                        let v = if ty == Ty::I64 {
                            ints[ni]
                        } else {
                            let t = f.add(Op::Trunc, ty, &[ints[ni]], addr);
                            pre.push(t);
                            t
                        };
                        out.push(v);
                        ni += 1;
                        continue;
                    }
                    // Passed on the stack.
                    let k = f.add(Op::Const((nstack * 8) as u64), Ty::I64, &[], addr);
                    let a = f.add(Op::Add, Ty::I64, &[sp, k], addr);
                    let l = f.add(Op::Load, ty, &[a], addr);
                    pre.extend([k, a, l]);
                    out.push(l);
                    nstack += 1;
                }
            }
        }
        let mut variadic = info.sig.as_ref().map(|s| s.variadic).unwrap_or(false);
        if let (false, Some(kn)) = (by_sig, info.known) {
            // Well-known C library function: fixed arguments by the table.
            let plausible = |v: V| !matches!(f.op(v), Op::Clobber(_) | Op::Undef | Op::Nop);
            let ki = ints
                .iter()
                .take(kn.nint as usize)
                .take_while(|&&c| plausible(c))
                .count();
            let kf = fps
                .iter()
                .take(kn.nfp as usize)
                .take_while(|&&c| plausible(c))
                .count();
            out.extend_from_slice(&ints[..ki]);
            out.extend_from_slice(&fps[..kf]);
            for &v in ints[..ki].iter().chain(fps[..kf].iter()) {
                if let Op::Init(l) = f.op(v) {
                    believed.insert(l, true);
                }
            }
            ni = ki;
            nf = kf;
            by_sig = true;
            variadic = kn.variadic;
        }
        if !by_sig || variadic {
            let cx = Ctx {
                f,
                spills: &spills,
                believed: believed.clone(),
                arg_locs: arg_locs.clone(),
                def_block: &def_block,
                ret_loc: abi.ret,
                fret_loc: LOC_FREG + abi.fret,
            };
            let cb = def_block.get(call as usize).copied().unwrap_or(u32::MAX);
            let syscall = f.syscalls.contains(&call);
            let ilocs: Vec<u32> = if syscall {
                Vec::new()
            } else {
                abi.int_args.iter().skip(ni).copied().collect()
            };
            let flocs: Vec<u32> = abi.fp_args.iter().skip(nf).map(|r| LOC_FREG + r).collect();
            let mut n_int = cx.prefix(&ints[ni..], &ilocs, info.tail, cb, false);
            let mut n_fp = cx.prefix(&fps[nf..], &flocs, info.tail, cb, true);
            // What the callee itself reads is a lower bound.
            if let (Some(t), false, false) =
                (info.target_addr, syscall, by_sig || info.known.is_some())
            {
                let pk = *peeked
                    .entry(t)
                    .or_insert_with(|| crate::peek::callee_args(arch, ctx, t));
                if let Some(Peek {
                    ints: pi,
                    fps: pf,
                    max_int: max_i,
                    ..
                }) = pk
                {
                    let ok_i = ints[ni..]
                        .iter()
                        .take_while(|&&c| cx.possible(c, &mut Vec::new()))
                        .count();
                    let ok_f = fps[nf..]
                        .iter()
                        .take_while(|&&c| cx.fp_value(c, &mut Vec::new()))
                        .count();
                    n_int = n_int.max(pi.min(ok_i));
                    n_fp = n_fp.max(pf.min(ok_f));
                    // A register the callee overwrites first thing is not an argument.
                    if let Some(m) = max_i {
                        n_int = n_int.min(m);
                    }
                }
            }
            out.extend_from_slice(&ints[ni..ni + n_int]);
            out.extend_from_slice(&fps[nf..nf + n_fp]);
            // Pass-through entry values become parameters of this function too.
            for &v in ints[ni..ni + n_int].iter().chain(fps[nf..nf + n_fp].iter()) {
                if let Op::Init(l) = f.op(v) {
                    believed.insert(l, true);
                }
            }
            // RISC-V vector arguments: the registers the callee reads before it
            // writes them, when its code can be looked at. Of a callee that is only
            // known to take vectors (an imported function), the registers set up in
            // front of the call.
            if !vcands.is_empty() && !by_sig {
                let read = info.target_addr.and_then(|t| {
                    peeked
                        .entry(t)
                        .or_insert_with(|| crate::peek::callee_args(arch, ctx, t))
                        .map(|p| p.vecs)
                });
                // A callee that returns a vector is one that takes them.
                let marked = info
                    .target_addr
                    .and_then(|t| ctx.vector_call_at(t))
                    .or(returns_vector.contains(&call).then_some(true));
                // Set up here: computed in the place the call is in, not carried
                // around a loop; or a parameter of this function, passed on.
                let local = |c: V| match f.op(c) {
                    Op::Phi => false,
                    Op::Init(l) => believed.get(&l).copied().unwrap_or(false),
                    _ => def_block.get(c as usize).copied() == Some(cb),
                };
                let mut open = true;
                for (k, &r) in ARG_REGS.iter().enumerate() {
                    let Some(&c) = vcands.get(k) else { break };
                    let is_arg = match (read, marked) {
                        (Some(mask), _) => mask & (1 << r) != 0,
                        // The mask register by itself; the others from the first
                        // up to one that was not set up.
                        (None, Some(true)) if r == 0 => local(c),
                        (None, Some(true)) => {
                            open &= local(c);
                            open
                        }
                        _ => false,
                    };
                    if is_arg && vector_plausible(f, c, &mut Vec::new()) {
                        out.push(c);
                    }
                }
            }
        }
        f.insts[call as usize].args = Args::from_vec(out);
        for (k, t) in declared {
            f.vec_uses.push((call, k, t));
        }
        if let Some(ci) = f.calls.get_mut(&call) {
            ci.pruned = true;
            ci.sp_off = sp_off;
            ci.sp_vk = sp_vk;
        }
        if !pre.is_empty() {
            before.insert(call, pre);
        }
    }
    if !before.is_empty() {
        for bi in 0..f.blocks.len() {
            let list = std::mem::take(&mut f.blocks[bi].insts);
            let mut out = Vec::with_capacity(list.len());
            for v in list {
                if let Some(mut p) = before.remove(&v) {
                    out.append(&mut p);
                }
                out.push(v);
            }
            f.blocks[bi].insts = out;
        }
    }
}

/// Could `v` be a vector put in an argument register for a call? Not what an earlier
/// call left there, and not what a register that takes no argument held on entry.
fn vector_plausible(f: &Func, v: V, seen: &mut Vec<V>) -> bool {
    match f.op(v) {
        Op::Clobber(_) | Op::Undef | Op::Nop => false,
        Op::Init(l) => is_arg_loc(l),
        Op::Phi => {
            if seen.contains(&v) {
                return true;
            }
            if seen.len() > 24 {
                return false;
            }
            seen.push(v);
            f.args(v).to_vec().iter().all(|&a| a != NOV && vector_plausible(f, a, seen))
        }
        _ => true,
    }
}

/// RISC-V: a call after which a register a vector is returned in is read, before
/// anything else is put there, returns a vector; what it left in the integer return
/// register is nothing then. Runs before the function's own returns are looked at,
/// so the offer those make of the same registers does not count as a read.
/// RISC-V: the calls after which a register a vector is returned in is read before
/// anything else is put there, with what stands for the content of the two registers
/// after the call (data, mask) and which one of them is read. The offer a return of
/// the function itself makes of the same registers is no read.
fn vector_returning(f: &Func, users: &[Vec<V>]) -> HashMap<V, (Vec<V>, V)> {
    let mut out = HashMap::new();
    let Some(vret) = f.strs.iter().position(|s| s == VRET).map(|k| k as u32) else {
        return out;
    };
    fn read(f: &Func, users: &[Vec<V>], vret: u32, v: V, seen: &mut Vec<V>) -> bool {
        users[v as usize].iter().any(|&u| match f.op(u) {
            Op::Intrin(n) if n == vret => false,
            // The destination as it was, of an operation that keeps part of it: the
            // register is written there, whatever it held.
            Op::Intrin(n) | Op::IntrinSE(n)
                if f.strs[n as usize].contains(crate::lift_rvv::KEEP)
                    && f.args(u).first() == Some(&v)
                    && f.args(u).iter().filter(|&&a| a == v).count() == 1 =>
            {
                false
            }
            Op::Phi => {
                !seen.contains(&u) && {
                    seen.push(u);
                    read(f, users, vret, u, seen)
                }
            }
            _ => true,
        })
    }
    // In the order the lifter wrote them.
    let mut by_call: HashMap<V, Vec<V>> = HashMap::new();
    for b in &f.blocks {
        for &v in &b.insts {
            if f.op(v) == Op::RetF && f.ty(v) == Ty::VScal {
                by_call.entry(f.arg(v, 0)).or_default().push(v);
            }
        }
    }
    for (c, mut rs) in by_call {
        if f.op(c) != Op::Call {
            continue;
        }
        rs.sort_unstable();
        let used: Vec<V> = rs.iter().copied().filter(|&r| read(f, users, vret, r, &mut Vec::new())).collect();
        if let [r] = used[..] {
            out.insert(c, (rs, r));
        }
    }
    out
}

fn users_of(f: &Func) -> Vec<Vec<V>> {
    let mut users: Vec<Vec<V>> = vec![Vec::new(); f.insts.len()];
    for b in &f.blocks {
        for &v in &b.insts {
            for &a in f.insts[v as usize].args.as_slice() {
                if a != NOV {
                    users[a as usize].push(v);
                }
            }
        }
    }
    users
}

pub(crate) fn vector_results(f: &mut Func, arch: Arch) {
    if arch != Arch::Riscv64 {
        return;
    }
    let users = users_of(f);
    let returning = vector_returning(f, &users);
    let ret_loc = abi(arch).ret;
    let fret_loc = LOC_FREG + abi(arch).fret;
    let mut after: HashMap<V, V> = HashMap::new();
    let mut calls: Vec<V> = returning.keys().copied().collect();
    calls.sort_unstable();
    for c in calls {
        let (rs, r) = returning[&c].clone();
        let addr = f.insts[c as usize].addr;
        // Whatever else looked at the call's value looked at the integer register,
        // and what it left in the float return register is nothing either.
        let junk = f.add(Op::Clobber(ret_loc), Ty::I64, &[], addr);
        after.insert(c, junk);
        for &u in &users[c as usize].clone() {
            if rs.contains(&u) {
                continue;
            }
            if f.op(u) == Op::RetF {
                f.insts[u as usize].op = Op::Clobber(fret_loc);
                f.insts[u as usize].args = Args::new(&[]);
                continue;
            }
            for a in f.insts[u as usize].args.as_mut_slice() {
                if *a == c {
                    *a = junk;
                }
            }
        }
        for b in f.blocks.iter_mut() {
            match &mut b.term {
                Term::Ret(x, _, _) | Term::Cond(x, _, _) | Term::IndJump(x) if *x == c => *x = junk,
                Term::Switch { idx, .. } if *idx == c => *idx = junk,
                _ => {}
            }
        }
        f.insts[c as usize].ty = Ty::VScal;
        for (k, &o) in rs.iter().enumerate() {
            if o == r {
                f.replace(o, c);
            } else {
                // The other register holds nothing.
                f.insts[o as usize].op = Op::Clobber(LOC_XREG + [8u32, 0][k.min(1)]);
                f.insts[o as usize].args = Args::new(&[]);
            }
        }
    }
    if after.is_empty() {
        return;
    }
    for bi in 0..f.blocks.len() {
        let list = std::mem::take(&mut f.blocks[bi].insts);
        let mut out = Vec::with_capacity(list.len() + 1);
        for v in list {
            out.push(v);
            if let Some(&j) = after.get(&v) {
                out.push(j);
            }
        }
        f.blocks[bi].insts = out;
    }
    f.compact();
}

/// How good a candidate for "the returned value" is `v`, as the content of the
/// integer or (`float`) the float return register: 0 = not at all (garbage), 1 = the
/// register still holds what it held on entry (only meaningful where the return
/// register doubles as first argument register), 2 = computed by the function. What
/// arrived in the return register of the other kind and was moved over is computed.
fn ret_quality(f: &Func, arch: Arch, v: V, float: bool, seen: &mut Vec<V>) -> u8 {
    let abi = abi(arch);
    if v == NOV {
        return 0;
    }
    match f.op(v) {
        Op::Clobber(_) | Op::Undef | Op::Nop => 0,
        Op::Init(l) => {
            let int_arg = abi.int_args.contains(&l);
            let fp_arg = is_freg(l) && abi.fp_args.contains(&(l - LOC_FREG));
            let same = if float { fp_arg && l - LOC_FREG == abi.fret } else { int_arg && l == abi.ret };
            if same {
                1
            } else if int_arg || fp_arg {
                2
            } else {
                0
            }
        }
        Op::Phi => {
            if seen.contains(&v) {
                return 2;
            }
            if seen.len() > 32 {
                return 0;
            }
            seen.push(v);
            let mut q = 1;
            for &a in f.args(v).to_vec().iter() {
                match ret_quality(f, arch, a, float, seen) {
                    0 => return 0,
                    2 => q = 2,
                    _ => {}
                }
            }
            q
        }
        // Cut down to a byte or a halfword, the entry value is not what it was: that
        // is a result. (Cut to 32 bits and extended again it is how unoptimized code
        // reloads an `int` argument, which says nothing.)
        Op::Trunc if f.ty(v).bits() < 32 && f.ty(v) != Ty::I1 => {
            match ret_quality(f, arch, f.arg(v, 0), float, seen) {
                0 => 0,
                _ => 2,
            }
        }
        Op::Zext | Op::Sext | Op::Trunc | Op::VecFrom | Op::VecTo => {
            ret_quality(f, arch, f.arg(v, 0), float, seen)
        }
        Op::InsLow => ret_quality(f, arch, f.arg(v, 1), float, seen),
        _ => 2,
    }
}

fn is_ret_value(f: &Func, arch: Arch, v: V, float: bool, seen: &mut Vec<V>) -> bool {
    ret_quality(f, arch, v, float, seen) == 2
}

/// Every return has a usable value and at least one of them was computed.
fn rets_return(f: &Func, arch: Arch, rets: &[usize], float: bool) -> bool {
    let mut any = false;
    for &b in rets {
        let Term::Ret(a, fv, _) = f.blocks[b].term else {
            return false;
        };
        match ret_quality(f, arch, if float { fv } else { a }, float, &mut Vec::new()) {
            0 => return false,
            2 => any = true,
            _ => {}
        }
    }
    any
}

/// Is `v` an extension from one common narrower width (`t`)? Constants fit anything
/// they survive a round trip through; phis must agree on all inputs.
fn ext_width(f: &Func, v: V, t: &mut Option<Ty>, seen: &mut Vec<V>) -> bool {
    let agree = |x: Ty, t: &mut Option<Ty>| -> bool {
        if x == Ty::I1 || !x.is_int() || x == Ty::I64 {
            return false;
        }
        match *t {
            None => {
                *t = Some(x);
                true
            }
            Some(y) => x == y,
        }
    };
    match f.op(v) {
        // A flag or byte zero-extended fits any integer result.
        Op::Zext if f.ty(f.arg(v, 0)).bits() < 32 => true,
        Op::Zext | Op::Sext => agree(f.ty(f.arg(v, 0)), t),
        // 32-bit register writes zero-extend: a constant that fits 32 bits is
        // compatible with an `int` result.
        Op::Const(c) => c <= 0xffff_ffff,
        Op::Call => agree(f.ty(v), t),
        Op::Phi => {
            if seen.contains(&v) {
                return true;
            }
            if seen.len() > 32 {
                return false;
            }
            seen.push(v);
            f.args(v)
                .to_vec()
                .iter()
                .all(|&a| a != NOV && ext_width(f, a, t, seen))
        }
        _ => false,
    }
}

/// Every return leaves on top of the x87 stack a value the function computed there.
fn x87_returned(f: &Func, rets: &[usize]) -> bool {
    fn computed(f: &Func, v: V, seen: &mut Vec<V>) -> bool {
        if v == NOV || f.ty(v) != Ty::F80 {
            return false;
        }
        match f.op(v) {
            Op::Init(_) | Op::Clobber(_) | Op::Undef | Op::Nop | Op::RetF | Op::AsmOut(_) => false,
            Op::Phi => {
                if seen.contains(&v) {
                    return true;
                }
                if seen.len() > 32 {
                    return false;
                }
                seen.push(v);
                f.args(v).to_vec().iter().all(|&a| computed(f, a, seen))
            }
            _ => true,
        }
    }
    rets.iter().all(|&b| match f.blocks[b].term {
        Term::Ret(_, _, xv) => computed(f, xv, &mut Vec::new()),
        _ => false,
    })
}

/// The two registers a RISC-V function can return a vector in, as the lifter offered
/// them at the return that ends block `b`: (data, mask).
fn vector_candidates(f: &Func, b: usize) -> Option<[V; 2]> {
    let Term::Ret(_, _, xv) = f.blocks[b].term else { return None };
    if xv == NOV {
        return None;
    }
    match f.op(xv) {
        Op::Intrin(n) if f.strs[n as usize] == VRET && f.args(xv).len() == 2 => Some([f.arg(xv, 0), f.arg(xv, 1)]),
        _ => None,
    }
}

/// Like `ret_quality`, for what vector register `loc` holds at a return.
fn vector_quality(f: &Func, v: V, loc: u32, seen: &mut Vec<V>) -> u8 {
    if v == NOV {
        return 0;
    }
    match f.op(v) {
        Op::Clobber(_) | Op::Undef | Op::Nop => 0,
        Op::Init(l) if l == loc => 1,
        // An argument moved over is a result; what some other register held is not.
        Op::Init(l) => 2 * is_arg_loc(l) as u8,
        Op::Phi => {
            if seen.contains(&v) {
                return 2;
            }
            if seen.len() > 32 {
                return 0;
            }
            seen.push(v);
            let mut q = 1;
            for &a in f.args(v).to_vec().iter() {
                match vector_quality(f, a, loc, seen) {
                    0 => return 0,
                    2 => q = 2,
                    _ => {}
                }
            }
            q
        }
        _ => 2,
    }
}

/// RISC-V: `v` is the first element of a vector moved to a float register
/// (`vfmv.f.s`), and the float type that is, where the type of the vector is known.
fn first_element(f: &Func, v: V) -> Option<Option<Ty>> {
    let Op::Intrin(n) = f.op(v) else { return None };
    if f.strs[n as usize] != "vfmv_f_s" {
        return None;
    }
    Some(match f.vec_ty.get(&f.res_ro(f.arg(v, 0))).map(|t| t.sew) {
        Some(16) => Some(Ty::F16),
        Some(32) => Some(Ty::F32),
        Some(64) => Some(Ty::F64),
        _ => None,
    })
}

/// A multiple of the length of a vector register in bytes: what an epilogue computes
/// to give back the part of the frame that holds vectors.
fn vlenb_scaled(f: &Func, v: V) -> bool {
    let lin = crate::opt::linear(f, v);
    lin.stack.is_none() && lin.c == 0 && lin.terms.is_empty() && lin.vlenb != 0
}

/// RISC-V: does the function return a vector, and in which of the two registers it
/// can be in (0: data, 1: a mask)? Only a function that is known to take or return
/// vectors, or that reads vector arguments, is asked. The register has to hold
/// something at every return and something computed at one of them; and where the
/// integer return register holds a result too, the one computed last is the result
/// (the other is a temporary left over).
fn vector_returned(f: &Func, arch: Arch, rets: &[usize], vcall: Option<bool>) -> Option<usize> {
    if arch != Arch::Riscv64 || vcall == Some(false) || rets.is_empty() {
        return None;
    }
    if vcall != Some(true) && !takes_vectors(f) {
        return None;
    }
    let when = |v: V| f.insts[v as usize].addr * 2 + (f.op(v) != Op::Phi) as u64;
    let mut best: Option<(usize, u64)> = None;
    for which in [0usize, 1] {
        let loc = LOC_XREG + [8u32, 0][which];
        let (mut any, mut latest) = (false, 0u64);
        let mut ok = true;
        for &b in rets {
            let c = vector_candidates(f, b)?;
            match vector_quality(f, c[which], loc, &mut Vec::new()) {
                0 => {
                    ok = false;
                    break;
                }
                2 => {
                    any = true;
                    latest = latest.max(when(c[which]));
                }
                _ => {}
            }
        }
        if ok && any && best.map(|b| latest > b.1).unwrap_or(true) {
            best = Some((which, latest));
        }
    }
    let (which, _) = best?;
    if rets_return(f, arch, rets, false) {
        let (mut vl, mut il) = (0, 0);
        for &b in rets {
            let (Term::Ret(a, _, _), Some(c)) = (&f.blocks[b].term, vector_candidates(f, b)) else {
                continue;
            };
            // What an epilogue computes to free the frame is no result.
            if when(c[which]) > when(*a) || vlenb_scaled(f, *a) {
                vl += 1;
            } else {
                il += 1;
            }
        }
        if il >= vl {
            return None;
        }
    }
    Some(which)
}

/// Does some instruction read a register a RISC-V vector argument arrives in, as the
/// caller left it?
pub(crate) fn takes_vectors(f: &Func) -> bool {
    f.blocks.iter().flat_map(|b| b.insts.iter()).any(|&v| {
        let op = f.op(v);
        let skip = matches!(op, Op::Phi | Op::Call) || matches!(op, Op::Intrin(n) if f.strs[n as usize] == VRET);
        !skip
            && f.args(v)
                .iter()
                .any(|&a| a != NOV && matches!(f.op(a), Op::Init(l) if is_arg_loc(l)))
    })
}

/// Decide what the function returns and rewrite every `Ret` terminator accordingly.
/// `vcall`: whether the function is known to take or return RISC-V vectors.
pub(crate) fn analyze_rets(
    f: &mut Func,
    arch: Arch,
    types: &TypeTable,
    info: Option<&FunctionInfo>,
    vcall: Option<bool>,
) -> RetInfo {
    let rets: Vec<usize> = (0..f.blocks.len())
        .filter(|&b| matches!(f.blocks[b].term, Term::Ret(..)))
        .collect();
    let mut decided: Option<Option<Ty>> = None;
    if let Some(info) = info {
        if let Some(r) = info.ret {
            decided = Some(match types.get(types.resolve(r)) {
                Type::Void => None,
                _ if arch == Arch::X86_64 && crate::lift::is_x87_type(types, r) => Some(Ty::F80),
                _ if arch == Arch::Riscv64 && rvv_type(types, r).is_some() => Some(Ty::VScal),
                _ => Some(scalar_of(types, r).map(|x| x.0).unwrap_or(Ty::I64)),
            });
        }
    }
    // Without a declared type: which of the two registers a vector is returned in.
    let mut vreg: Option<usize> = None;
    let ty = match decided {
        Some(t) => t,
        None => {
            if rets.is_empty() {
                None
            } else if x87_returned(f, &rets) {
                // Compiled code leaves the x87 stack empty unless it returns a
                // `long double` there.
                Some(Ty::F80)
            } else if let Some(which) = vector_returned(f, arch, &rets, vcall) {
                vreg = Some(which);
                Some(Ty::VScal)
            } else {
                let mut int_ok = rets_return(f, arch, &rets, false);
                // RISC-V: giving back the part of a frame that holds vectors leaves
                // its size in the integer return register. That is not a result.
                let sp = abi(arch).sp;
                let scaled = arch == Arch::Riscv64
                    && f.hints.iter().any(|h| h.1 == sp && matches!(f.op(f.res_ro(h.0)), Op::VStackAddr(..)));
                let left_over = |f: &Func, a: V| scaled && a != NOV && vlenb_scaled(f, a);
                let freed = int_ok && rets.iter().all(|&b| matches!(f.blocks[b].term, Term::Ret(a, _, _) if left_over(f, a)));
                if freed {
                    int_ok = false;
                }
                // Both registers hold something: the result is what was computed
                // last; the other one is a leftover temporary.
                let float_like = |f: &Func, v: V| -> bool {
                    v != NOV
                        && match f.op(v) {
                            Op::VecFrom => f.ty(f.arg(v, 0)).is_float(),
                            Op::Phi => true,
                            _ => first_element(f, v).is_some(),
                        }
                };
                if int_ok {
                    let (mut fl, mut il) = (0, 0);
                    for &b in &rets {
                        if let Term::Ret(a, fv, _) = f.blocks[b].term {
                            if float_like(f, fv) && is_ret_value(f, arch, fv, true, &mut Vec::new()) {
                                // A phi sits at the top of its block, before any instruction.
                                let when = |v: V| {
                                    f.insts[v as usize].addr * 2 + (f.op(v) != Op::Phi) as u64
                                };
                                if when(fv) > when(a) || left_over(f, a) {
                                    fl += 1;
                                } else {
                                    il += 1;
                                }
                            } else {
                                il += 1;
                            }
                        }
                    }
                    if fl > il {
                        int_ok = false;
                    }
                }
                if int_ok {
                    // Narrow when every returned value is an extension from one width.
                    let mut t: Option<Ty> = None;
                    let mut same = true;
                    for &b in &rets {
                        let Term::Ret(a, _, _) = f.blocks[b].term else {
                            continue;
                        };
                        if !ext_width(f, a, &mut t, &mut Vec::new()) {
                            same = false;
                        }
                    }
                    // Only constants: `int` unless one needs more than 32 bits.
                    let dflt = if arch == Arch::X86_64 {
                        Ty::I32
                    } else {
                        Ty::I64
                    };
                    Some(if same { t.unwrap_or(dflt) } else { Ty::I64 })
                } else {
                    // Where the integer register only holds what freeing the frame
                    // left, a float is the result if the function made one: what a
                    // call left in the float register is as likely nothing.
                    let made = |f: &Func| {
                        rets.iter().any(|&b| matches!(f.blocks[b].term, Term::Ret(_, fv, _) if float_like(f, fv)))
                    };
                    let f_ok = rets_return(f, arch, &rets, true) && (!freed || made(f));
                    if f_ok {
                        // The narrowest float type some return puts there.
                        let mut t = Ty::F64;
                        for &b in &rets {
                            if let Term::Ret(_, fv, _) = f.blocks[b].term {
                                let ft = match f.op(fv) {
                                    Op::VecFrom => f.ty(f.arg(fv, 0)),
                                    _ => first_element(f, fv).flatten().unwrap_or(Ty::F64),
                                };
                                if ft.is_float() && ft.bits() < t.bits() {
                                    t = ft;
                                }
                            }
                        }
                        Some(t)
                    } else {
                        None
                    }
                }
            }
        }
    };
    for b in rets {
        let Term::Ret(a, fv, xv) = f.blocks[b].term else {
            continue;
        };
        let addr = f.blocks[b].term_addr;
        let nv = match ty {
            None => NOV,
            Some(Ty::F80) => xv,
            Some(Ty::VScal) => match (vreg, vector_candidates(f, b)) {
                (Some(which), Some(c)) => c[which],
                // Declared: the lifter read the register of the declared type.
                (None, None) => xv,
                _ => NOV,
            },
            Some(t) if t.is_float() => {
                if fv == NOV {
                    NOV
                } else {
                    let v = f.add(Op::VecTo, t, &[fv], addr);
                    f.blocks[b].insts.push(v);
                    v
                }
            }
            Some(t) => {
                if a == NOV {
                    NOV
                } else if t == f.ty(a) {
                    a
                } else {
                    let v = f.add(Op::Trunc, t, &[a], addr);
                    f.blocks[b].insts.push(v);
                    v
                }
            }
        };
        f.blocks[b].term = Term::Ret(nv, NOV, NOV);
    }
    RetInfo { ty, vty: None }
}

/// Calls whose float return register is what the code actually reads become calls
/// returning a float.
pub(crate) fn fix_float_returns(f: &mut Func) {
    let uses = f.use_counts();
    let n = f.insts.len();
    let mut users: Vec<Vec<V>> = vec![Vec::new(); n];
    for b in &f.blocks {
        for &v in &b.insts {
            for &a in f.insts[v as usize].args.as_slice() {
                if a != NOV {
                    users[a as usize].push(v);
                }
            }
        }
    }
    let all: Vec<V> = f
        .blocks
        .iter()
        .flat_map(|b| b.insts.iter().copied())
        .collect();
    let mut forwarded = false;
    for r in all {
        if f.op(r) != Op::RetF {
            continue;
        }
        let c = f.arg(r, 0);
        if f.op(c) != Op::Call || uses[c as usize] != 1 || uses[r as usize] == 0 {
            continue;
        }
        if f.ty(r) == Ty::F80 || f.ty(r) == Ty::VScal {
            // What the call left on the x87 stack is read: it returns `long double`.
            // What it left in a RISC-V vector register is read: it returns a vector.
            f.insts[c as usize].ty = f.ty(r);
            f.replace(r, c);
            forwarded = true;
            continue;
        }
        let mut t = Ty::F64;
        for narrow in [Ty::F32, Ty::F16] {
            if !users[r as usize].is_empty()
                && users[r as usize]
                    .iter()
                    .all(|&u| f.op(u) == Op::VecTo && f.ty(u) == narrow)
            {
                t = narrow;
            }
        }
        f.insts[c as usize].ty = t;
        f.insts[r as usize].op = Op::VecFrom;
    }
    if forwarded {
        f.compact();
    }
}
