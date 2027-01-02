//! Call-site argument recovery and return-value analysis on SSA form.

use crate::ir::*;
use crate::lift::{abi, scalar_of};
use crate::types::*;
use crate::Arch;
use std::collections::HashMap;

/// What the function returns, as far as we can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct RetInfo {
    /// `None`: nothing (void).
    pub ty: Option<Ty>,
}

struct Ctx<'a> {
    f: &'a Func,
    believed: HashMap<u32, bool>,
    arg_locs: Vec<u32>,
    def_block: &'a [u32],
    ret_loc: u32,
    fret_loc: u32,
}

impl<'a> Ctx<'a> {
    /// Could `v` be a value deliberately placed in an argument register?
    fn plausible(&self, v: V, seen: &mut Vec<V>) -> bool {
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
                    .all(|&a| a != NOV && self.plausible(a, seen))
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
    let mut peeked: HashMap<u64, Option<(usize, usize, Option<usize>)>> = HashMap::new();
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
    let mut before: HashMap<V, Vec<V>> = HashMap::new();
    for call in calls {
        if f.fwd[call as usize] != call || f.op(call) != Op::Call {
            continue;
        }
        let info = f.calls[&call].clone();
        let args: Vec<V> = f.args(call).to_vec();
        if args.len() < 2 + info.nint as usize + info.nfp as usize {
            continue;
        }
        let target = args[0];
        let sp = args[1];
        let ints = &args[2..2 + info.nint as usize];
        let fps = &args[2 + info.nint as usize..2 + info.nint as usize + info.nfp as usize];
        let addr = f.insts[call as usize].addr;
        let sp_off = match f.op(sp) {
            Op::StackAddr(o) => Some(o),
            _ => None,
        };
        let mut out: Vec<V> = vec![target];
        let mut pre: Vec<V> = Vec::new();
        let (mut ni, mut nf) = (0usize, 0usize);
        let mut by_sig = false;
        if let Some(sig) = &info.sig {
            // All parameters must be scalars for the ABI assignment to be trusted.
            let kinds: Option<Vec<(Ty, bool)>> = sig
                .params
                .iter()
                .map(|(_, t)| {
                    t.and_then(|t| {
                        scalar_of(types, t).or_else(|| {
                            (arch == Arch::X86_64 && crate::lift::is_x87_type(types, t))
                                .then_some((Ty::F80, true))
                        })
                    })
                })
                .collect();
            if let Some(kinds) = kinds {
                by_sig = true;
                let mut nstack = 0i64;
                for (ty, _) in kinds {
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
                if let Some((pi, pf, max_i)) = pk {
                    let ok_i = ints[ni..]
                        .iter()
                        .take_while(|&&c| cx.plausible(c, &mut Vec::new()))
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
        }
        f.insts[call as usize].args = Args::from_vec(out);
        if let Some(ci) = f.calls.get_mut(&call) {
            ci.pruned = true;
            ci.sp_off = sp_off;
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

/// How good a candidate for "the returned value" is `v`: 0 = not at all (garbage),
/// 1 = the register still holds what it held on entry (only meaningful where the
/// return register doubles as first argument register), 2 = computed by the function.
fn ret_quality(f: &Func, arch: Arch, v: V, seen: &mut Vec<V>) -> u8 {
    let abi = abi(arch);
    if v == NOV {
        return 0;
    }
    match f.op(v) {
        Op::Clobber(_) | Op::Undef | Op::Nop => 0,
        Op::Init(l) => {
            let int_arg = abi.int_args.contains(&l);
            let fp_arg = is_freg(l) && abi.fp_args.contains(&(l - LOC_FREG));
            if (int_arg && l == abi.ret) || (fp_arg && l - LOC_FREG == abi.fret) {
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
                match ret_quality(f, arch, a, seen) {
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
            match ret_quality(f, arch, f.arg(v, 0), seen) {
                0 => 0,
                _ => 2,
            }
        }
        Op::Zext | Op::Sext | Op::Trunc | Op::VecFrom | Op::VecTo => {
            ret_quality(f, arch, f.arg(v, 0), seen)
        }
        Op::InsLow => ret_quality(f, arch, f.arg(v, 1), seen),
        _ => 2,
    }
}

fn is_ret_value(f: &Func, arch: Arch, v: V, seen: &mut Vec<V>) -> bool {
    ret_quality(f, arch, v, seen) == 2
}

/// Every return has a usable value and at least one of them was computed.
fn rets_return(f: &Func, arch: Arch, rets: &[usize], float: bool) -> bool {
    let mut any = false;
    for &b in rets {
        let Term::Ret(a, fv, _) = f.blocks[b].term else {
            return false;
        };
        match ret_quality(f, arch, if float { fv } else { a }, &mut Vec::new()) {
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

/// Decide what the function returns and rewrite every `Ret` terminator accordingly.
pub(crate) fn analyze_rets(
    f: &mut Func,
    arch: Arch,
    types: &TypeTable,
    info: Option<&FunctionInfo>,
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
                _ => Some(scalar_of(types, r).map(|x| x.0).unwrap_or(Ty::I64)),
            });
        }
    }
    let ty = match decided {
        Some(t) => t,
        None => {
            if rets.is_empty() {
                None
            } else if x87_returned(f, &rets) {
                // Compiled code leaves the x87 stack empty unless it returns a
                // `long double` there.
                Some(Ty::F80)
            } else {
                let mut int_ok = rets_return(f, arch, &rets, false);
                // Both registers hold something: the result is what was computed
                // last; the other one is a leftover temporary.
                let float_like = |f: &Func, v: V| -> bool {
                    v != NOV
                        && match f.op(v) {
                            Op::VecFrom => f.ty(f.arg(v, 0)).is_float(),
                            Op::Phi => true,
                            _ => false,
                        }
                };
                if int_ok {
                    let (mut fl, mut il) = (0, 0);
                    for &b in &rets {
                        if let Term::Ret(a, fv, _) = f.blocks[b].term {
                            if float_like(f, fv) && is_ret_value(f, arch, fv, &mut Vec::new()) {
                                // A phi sits at the top of its block, before any instruction.
                                let when = |v: V| {
                                    f.insts[v as usize].addr * 2 + (f.op(v) != Op::Phi) as u64
                                };
                                if when(fv) > when(a) {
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
                    let f_ok = rets_return(f, arch, &rets, true);
                    if f_ok {
                        let mut t = Ty::F64;
                        for &b in &rets {
                            if let Term::Ret(_, fv, _) = f.blocks[b].term {
                                if f.op(fv) == Op::VecFrom && f.ty(f.arg(fv, 0)) == Ty::F32 {
                                    t = Ty::F32;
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
    RetInfo { ty }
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
        if f.ty(r) == Ty::F80 {
            // What the call left on the x87 stack is read: it returns `long double`.
            f.insts[c as usize].ty = Ty::F80;
            f.replace(r, c);
            forwarded = true;
            continue;
        }
        let mut t = Ty::F64;
        if !users[r as usize].is_empty()
            && users[r as usize]
                .iter()
                .all(|&u| f.op(u) == Op::VecTo && f.ty(u) == Ty::F32)
        {
            t = Ty::F32;
        }
        f.insts[c as usize].ty = t;
        f.insts[r as usize].op = Op::VecFrom;
    }
    if forwarded {
        f.compact();
    }
}
