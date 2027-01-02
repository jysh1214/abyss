//! Out of SSA: phi copies, liveness, interference-checked coalescing into variables,
//! and folding of single-use values into expression trees.

use crate::ast::*;
use crate::ir::*;
use std::collections::{HashMap, HashSet};

pub(crate) const NO_HINT: u32 = u32::MAX;

pub(crate) struct Lowered {
    pub blocks: Vec<LBlock>,
    /// Variable id of each value (NO_HINT when the value never is a variable).
    pub var_of: Vec<u32>,
    pub var_members: Vec<Vec<V>>,
    pub var_ty: Vec<Ty>,
    /// Naming hint id of each variable (see `lower`), or NO_HINT.
    pub var_hint: Vec<u32>,
    pub coalescing_skipped: bool,
}

struct Live<'a> {
    f: &'a Func,
    blk: Vec<u32>,
    pos: Vec<i32>,
    live_in: HashSet<u64>,
    live_out: HashSet<u64>,
    last_use: HashMap<u64, i32>,
    din: Vec<u32>,
    dout: Vec<u32>,
}

fn key(b: u32, v: V) -> u64 {
    ((b as u64) << 32) | v as u64
}

impl<'a> Live<'a> {
    fn dominates(&self, a: u32, b: u32) -> bool {
        self.din[a as usize] <= self.din[b as usize]
            && self.dout[b as usize] <= self.dout[a as usize]
    }
    fn def_dominates(&self, a: V, b: V) -> bool {
        let (ba, bb) = (self.blk[a as usize], self.blk[b as usize]);
        if ba != bb {
            self.dominates(ba, bb)
        } else {
            self.pos[a as usize] <= self.pos[b as usize]
        }
    }
    /// Is `a` live just after the definition of `b`? (`a`'s definition dominates `b`'s.)
    fn live_after_def(&self, a: V, b: V) -> bool {
        let bb = self.blk[b as usize];
        if self.live_out.contains(&key(bb, a)) {
            return true;
        }
        match self.last_use.get(&key(bb, a)) {
            Some(&p) => p > self.pos[b as usize],
            None => false,
        }
    }
    fn interfere(&self, a: V, b: V) -> bool {
        if a == b {
            return false;
        }
        if self.blk[a as usize] == u32::MAX || self.blk[b as usize] == u32::MAX {
            return false;
        }
        let (x, y) = if self.def_dominates(a, b) {
            (a, b)
        } else if self.def_dominates(b, a) {
            (b, a)
        } else {
            return false;
        };
        // A copy holds the same value as its source for as long as both live.
        if self.f.op(y) == Op::Copy && self.f.arg(y, 0) == x {
            return false;
        }
        if self.blk[x as usize] == self.blk[y as usize]
            && self.pos[x as usize] == self.pos[y as usize]
        {
            // Two phis of one block: defined together.
            return self.live_after_def(x, y) && self.live_after_def(y, x);
        }
        self.live_after_def(x, y)
    }
}

struct Uf {
    parent: Vec<u32>,
    members: HashMap<u32, Vec<V>>,
}

impl Uf {
    fn find(&mut self, v: u32) -> u32 {
        let mut r = v;
        while self.parent[r as usize] != r {
            r = self.parent[r as usize];
        }
        let mut c = v;
        while self.parent[c as usize] != r {
            let n = self.parent[c as usize];
            self.parent[c as usize] = r;
            c = n;
        }
        r
    }
    fn members_of(&mut self, r: u32) -> Vec<V> {
        self.members.get(&r).cloned().unwrap_or_else(|| vec![r])
    }
    fn union(&mut self, a: u32, b: u32) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra == rb {
            return;
        }
        let mut ma = self.members.remove(&ra).unwrap_or_else(|| vec![ra]);
        let mb = self.members.remove(&rb).unwrap_or_else(|| vec![rb]);
        ma.extend(mb);
        self.parent[rb as usize] = ra;
        self.members.insert(ra, ma);
    }
    fn try_union(&mut self, live: &Live, a: u32, b: u32) -> bool {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra == rb {
            return true;
        }
        let ma = self.members_of(ra);
        let mb = self.members_of(rb);
        if ma.len() * mb.len() > 4096 {
            return false;
        }
        for &x in &ma {
            for &y in &mb {
                if live.interfere(x, y) {
                    return false;
                }
            }
        }
        self.union(ra, rb);
        true
    }
}

fn is_leaf_const(op: Op) -> bool {
    matches!(
        op,
        Op::Const(_) | Op::Addr(_) | Op::StackAddr(_) | Op::VStackAddr(..) | Op::Undef
    )
}

fn is_named_leaf(op: Op) -> bool {
    matches!(op, Op::Init(_) | Op::Param(_) | Op::Clobber(_))
}

fn is_pure(op: Op) -> bool {
    !matches!(
        op,
        Op::Load
            | Op::Store
            | Op::Call
            | Op::IntrinSE(_)
            | Op::Asm(_)
            | Op::AsmOut(_)
            | Op::Phi
            | Op::Copy
            | Op::RetF
    ) && !is_named_leaf(op)
}

fn is_cast(op: Op) -> bool {
    matches!(
        op,
        Op::Zext | Op::Sext | Op::Trunc | Op::VecTo | Op::VecFrom | Op::Bitcast
    )
}

/// `hint[v]`: naming hint id per value (debug variable or stack slot), NO_HINT if none.
/// Classes carrying the same hint are merged when they do not interfere.
pub(crate) fn lower(f: &mut Func, hint: &mut Vec<u32>) -> Lowered {
    // Phi copies that cannot be coalesced must run only on their own edge: split
    // critical edges into blocks with phis. Blocks that stay empty are threaded away
    // again before structuring.
    {
        let nb0 = f.blocks.len();
        let mut split = false;
        for bi in 0..nb0 {
            if f.blocks[bi]
                .insts
                .first()
                .map(|&v| f.insts[v as usize].op != Op::Phi)
                .unwrap_or(true)
            {
                continue;
            }
            let preds = f.blocks[bi].preds.clone();
            for p in preds {
                if f.blocks[p as usize].succs().len() < 2 {
                    continue;
                }
                let e = f.blocks.len() as B;
                let at = f.blocks[p as usize].term_addr;
                f.blocks.push(BlockData {
                    start: at,
                    end: at,
                    insts: Vec::new(),
                    term: Term::Jump(bi as B),
                    term_addr: at,
                    preds: vec![p],
                });
                match &mut f.blocks[p as usize].term {
                    Term::Cond(_, t, el) => {
                        if *t == bi as B {
                            *t = e;
                        }
                        if *el == bi as B {
                            *el = e;
                        }
                    }
                    Term::Switch { cases, default, .. } => {
                        for (_, t) in cases.iter_mut() {
                            if *t == bi as B {
                                *t = e;
                            }
                        }
                        if let Some(d) = default {
                            if *d == bi as B {
                                *d = e;
                            }
                        }
                    }
                    _ => {}
                }
                // Keep the phi operand order: the new block takes the old one's place.
                if let Some(slot) = f.blocks[bi].preds.iter_mut().find(|x| **x == p) {
                    *slot = e;
                }
                split = true;
            }
        }
        if split {
            // Dominators changed; predecessor lists were maintained by hand above so
            // phi operand positions stay valid.
            let succs: Vec<Vec<B>> = f.blocks.iter().map(|b| b.succs()).collect();
            let (rpo, idom) = crate::ssa::graph_dom(&succs, 0);
            f.rpo = rpo;
            f.idom = idom;
        }
    }
    let nb = f.blocks.len();
    // ---- A. isolate phis with copies ----
    for bi in 0..nb {
        let list = std::mem::take(&mut f.blocks[bi].insts);
        let nphi = list
            .iter()
            .take_while(|&&v| f.insts[v as usize].op == Op::Phi)
            .count();
        if nphi == 0 {
            f.blocks[bi].insts = list;
            continue;
        }
        let preds = f.blocks[bi].preds.clone();
        let mut new_phis = Vec::with_capacity(nphi);
        for &p in &list[..nphi] {
            let ty = f.insts[p as usize].ty;
            let addr = f.insts[p as usize].addr;
            let args: Vec<V> = f.args(p).to_vec();
            let mut cargs = Vec::with_capacity(args.len());
            for (k, &a) in args.iter().enumerate() {
                let c = f.add(
                    Op::Copy,
                    ty,
                    &[a],
                    f.blocks
                        .get(preds.get(k).copied().unwrap_or(0) as usize)
                        .map(|b| b.term_addr)
                        .unwrap_or(addr),
                );
                if let Some(&pr) = preds.get(k) {
                    if pr as usize == bi {
                        // self-loop: appended below, after the block body is restored
                        f.blocks[bi].insts.push(c);
                    } else {
                        f.blocks[pr as usize].insts.push(c);
                    }
                }
                cargs.push(c);
            }
            let np = f.add_vec(Op::Phi, ty, cargs, addr);
            f.insts[p as usize].op = Op::Copy;
            f.insts[p as usize].args = Args::new(&[np]);
            new_phis.push(np);
        }
        // Self-loop copies were parked in the (empty) list; keep them for the end.
        let parked = std::mem::take(&mut f.blocks[bi].insts);
        let mut out = new_phis;
        out.extend_from_slice(&list);
        out.extend(parked);
        f.blocks[bi].insts = out;
    }
    let n = f.insts.len();
    hint.resize(n, NO_HINT);
    // Copies inherit the hint of what they copy from / to.
    for bi in 0..nb {
        for &v in &f.blocks[bi].insts {
            if f.insts[v as usize].op == Op::Copy {
                let s = f.arg(v, 0);
                if hint[v as usize] == NO_HINT && f.op(s) == Op::Phi {
                    // result copy of a phi keeps its own hint (set by the caller)
                } else if hint[v as usize] == NO_HINT {
                    hint[v as usize] = hint[s as usize];
                }
            }
        }
    }
    // ---- B. positions ----
    let mut blk = vec![u32::MAX; n];
    let mut pos = vec![0i32; n];
    for bi in 0..nb {
        for (i, &v) in f.blocks[bi].insts.iter().enumerate() {
            blk[v as usize] = bi as u32;
            pos[v as usize] = if f.insts[v as usize].op == Op::Phi {
                -1
            } else {
                i as i32
            };
        }
    }
    // Dominator tree numbering.
    let children = crate::ssa::dom_children(f);
    let mut din = vec![0u32; nb];
    let mut dout = vec![0u32; nb];
    {
        let mut t = 0u32;
        let mut st: Vec<(u32, usize)> = vec![(0, 0)];
        if nb > 0 {
            din[0] = 0;
        }
        while let Some(&mut (b, ref mut i)) = st.last_mut() {
            if *i < children[b as usize].len() {
                let c = children[b as usize][*i];
                *i += 1;
                t += 1;
                din[c as usize] = t;
                st.push((c, 0));
            } else {
                t += 1;
                dout[b as usize] = t;
                st.pop();
            }
        }
    }
    // ---- C. liveness ----
    let mut live = Live {
        f,
        blk,
        pos,
        live_in: HashSet::new(),
        live_out: HashSet::new(),
        last_use: HashMap::new(),
        din,
        dout,
    };
    let mut uses = vec![0u32; n];
    let mut users: Vec<Vec<V>> = vec![Vec::new(); n];
    let mut user = vec![NOV; n];
    let mut user_block = vec![u32::MAX; n];
    let mut work: Vec<(V, u32)> = Vec::new();
    let mut budget: u64 = 6_000_000;
    let mut too_big = false;
    for bi in 0..nb {
        let b = bi as u32;
        let len = f.blocks[bi].insts.len() as i32;
        for (i, &v) in f.blocks[bi].insts.iter().enumerate() {
            let is_phi = f.insts[v as usize].op == Op::Phi;
            for (k, &a) in f.insts[v as usize].args.as_slice().iter().enumerate() {
                if a == NOV {
                    continue;
                }
                uses[a as usize] += 1;
                user[a as usize] = v;
                user_block[a as usize] = b;
                if users[a as usize].len() < 6 {
                    users[a as usize].push(v);
                }
                if is_phi {
                    // used at the end of the k-th predecessor
                    if let Some(&p) = f.blocks[bi].preds.get(k) {
                        live.live_out.insert(key(p, a));
                        if live.blk[a as usize] != p {
                            work.push((a, p));
                        }
                    }
                } else {
                    let e = live.last_use.entry(key(b, a)).or_insert(i as i32);
                    if *e < i as i32 {
                        *e = i as i32;
                    }
                    if live.blk[a as usize] != b {
                        work.push((a, b));
                    }
                }
            }
        }
        for a in f.term_uses(b) {
            uses[a as usize] += 1;
            user[a as usize] = NOV;
            user_block[a as usize] = b;
            live.last_use.insert(key(b, a), len);
            if live.blk[a as usize] != b {
                work.push((a, b));
            }
        }
    }
    while let Some((a, b)) = work.pop() {
        if budget == 0 {
            too_big = true;
            break;
        }
        if !live.live_in.insert(key(b, a)) {
            continue;
        }
        budget -= 1;
        for &p in &f.blocks[b as usize].preds {
            live.live_out.insert(key(p, a));
            if live.blk[a as usize] != p {
                work.push((a, p));
            }
        }
    }
    // ---- D/E. classes ----
    let mut uf = Uf {
        parent: (0..n as u32).collect(),
        members: HashMap::new(),
    };
    for bi in 0..nb {
        for &v in &f.blocks[bi].insts {
            if f.insts[v as usize].op == Op::Phi {
                for &a in f.insts[v as usize].args.as_slice() {
                    if a != NOV {
                        uf.union(v, a);
                    }
                }
            }
        }
    }
    if !too_big {
        for bi in 0..nb {
            for &v in &f.blocks[bi].insts {
                if f.insts[v as usize].op == Op::Copy {
                    let s = f.arg(v, 0);
                    if is_leaf_const(f.op(s)) || live.blk[s as usize] == u32::MAX {
                        continue;
                    }
                    uf.try_union(&live, v, s);
                }
            }
        }
        // Same source variable / stack slot: one output variable when the pieces never
        // live at the same time.
        let mut by_hint: HashMap<u32, Vec<u32>> = HashMap::new();
        for &b in &f.rpo {
            for &v in &f.blocks[b as usize].insts {
                let h = hint[v as usize];
                if h == NO_HINT || is_leaf_const(f.op(v)) {
                    continue;
                }
                let r = uf.find(v);
                let e = by_hint.entry(h).or_default();
                if !e.contains(&r) {
                    e.push(r);
                }
            }
        }
        let mut hs: Vec<u32> = by_hint.keys().copied().collect();
        hs.sort_unstable();
        for h in hs {
            let roots = &by_hint[&h];
            if roots.len() < 2 || roots.len() > 64 {
                continue;
            }
            let first = roots[0];
            for &r in &roots[1..] {
                // Greedy: fold into the first class, else into any earlier one.
                if !uf.try_union(&live, first, r) {
                    for &o in roots {
                        if o == r {
                            break;
                        }
                        if uf.try_union(&live, o, r) {
                            break;
                        }
                    }
                }
            }
        }
    }
    // Dense variable ids for classes that have at least one non-constant member.
    let mut var_of = vec![NO_HINT; n];
    let mut var_members: Vec<Vec<V>> = Vec::new();
    let mut var_ty: Vec<Ty> = Vec::new();
    let mut root_var: HashMap<u32, u32> = HashMap::new();
    let mut class_size = vec![1u32; n];
    for &b in &f.rpo {
        for &v in &f.blocks[b as usize].insts {
            if is_leaf_const(f.op(v)) {
                continue;
            }
            let r = uf.find(v);
            let id = *root_var.entry(r).or_insert_with(|| {
                var_members.push(Vec::new());
                var_ty.push(f.insts[v as usize].ty);
                (var_members.len() - 1) as u32
            });
            var_of[v as usize] = id;
            var_members[id as usize].push(v);
            // A vector variable is as wide as the widest value kept in it.
            let t = f.insts[v as usize].ty;
            if t.is_vec() && var_ty[id as usize].is_vec() && t.bits() > var_ty[id as usize].bits() {
                var_ty[id as usize] = t;
            }
        }
    }
    for m in &var_members {
        for &v in m {
            class_size[v as usize] = m.len() as u32;
        }
    }
    let mut var_hint = vec![NO_HINT; var_members.len()];
    for (id, m) in var_members.iter().enumerate() {
        // Majority vote; parameters win outright.
        let mut counts: Vec<(u32, u32)> = Vec::new();
        for &v in m {
            let h = hint[v as usize];
            if h == NO_HINT {
                continue;
            }
            if matches!(f.op(v), Op::Param(_) | Op::Init(_)) {
                counts.push((h, 1000));
                continue;
            }
            match counts.iter_mut().find(|c| c.0 == h) {
                Some(c) => c.1 += 1,
                None => counts.push((h, 1)),
            }
        }
        if let Some(best) = counts.iter().max_by_key(|c| (c.1, std::cmp::Reverse(c.0))) {
            var_hint[id] = best.0;
        }
    }

    // ---- F. inlining decisions ----
    // Per block: positions where each multi-member variable is (re)defined.
    let mut class_defs: HashMap<u64, Vec<i32>> = HashMap::new();
    for bi in 0..nb {
        for (i, &v) in f.blocks[bi].insts.iter().enumerate() {
            if var_of[v as usize] != NO_HINT && class_size[v as usize] > 1 {
                // A copy inside one variable assigns nothing.
                if f.insts[v as usize].op == Op::Copy
                    && var_of[f.arg(v, 0) as usize] == var_of[v as usize]
                {
                    continue;
                }
                class_defs
                    .entry(key(bi as u32, var_of[v as usize]))
                    .or_default()
                    .push(i as i32);
            }
        }
    }
    let redefined = |b: u32, var: u32, lo: i32, hi: i32| -> bool {
        match class_defs.get(&key(b, var)) {
            Some(ps) => ps.iter().any(|&p| p > lo && p < hi),
            None => false,
        }
    };
    // A computation is never moved into a different loop than the one it runs in:
    // the output should show what executes per iteration.
    let loop_of = {
        let succs: Vec<Vec<B>> = f.blocks.iter().map(|b| b.succs()).collect();
        crate::ssa::innermost_loops(&succs, &f.rpo, &f.idom)
    };
    let mut inline = vec![false; n];
    let mut root_pos = vec![0i32; n];
    let mut depth = vec![0u32; n];
    for bi in 0..nb {
        let b = bi as u32;
        let list = &f.blocks[bi].insts;
        let len = list.len() as i32;
        // Prefix counts of memory writers / memory-touching instructions.
        let mut wr = vec![0u32; list.len() + 1];
        let mut any = vec![0u32; list.len() + 1];
        for (i, &v) in list.iter().enumerate() {
            let op = f.insts[v as usize].op;
            let w = matches!(op, Op::Store | Op::Call | Op::IntrinSE(_) | Op::Asm(_)) as u32;
            let a = (w == 1 || op == Op::Load) as u32;
            wr[i + 1] = wr[i] + w;
            any[i + 1] = any[i] + a;
        }
        for i in (0..list.len()).rev() {
            let v = list[i];
            let op = f.insts[v as usize].op;
            if is_leaf_const(op) {
                inline[v as usize] = true;
                continue;
            }
            if is_named_leaf(op)
                || matches!(
                    op,
                    Op::Phi | Op::Copy | Op::Store | Op::Asm(_) | Op::AsmOut(_)
                )
            {
                continue;
            }
            let u = uses[v as usize];
            if u == 0 || class_size[v as usize] != 1 {
                continue;
            }
            let args = f.insts[v as usize].args.as_slice();
            let singleton_args = args
                .iter()
                .all(|&a| a == NOV || is_leaf_const(f.op(a)) || class_size[a as usize] == 1);
            let pure = is_pure(op);
            if u > 1 {
                // Cheap casts of never-reassigned values are simply repeated.
                if is_cast(op) && singleton_args {
                    let a = args[0];
                    if is_leaf_const(f.op(a)) || is_named_leaf(f.op(a)) {
                        inline[v as usize] = true;
                        root_pos[v as usize] = i32::MAX;
                    }
                }
                // An address shared by a few memory accesses of this block
                // (`p[i].x * p[i].y`) is repeated at each of them rather than named.
                let addr_like =
                    matches!(op, Op::Add | Op::Sub) && f.insts[v as usize].ty == Ty::I64;
                if addr_like && u <= 4 && users[v as usize].len() == u as usize {
                    let mut far = i as i32;
                    let mut ok = true;
                    for &us in &users[v as usize] {
                        let uo = f.op(us);
                        let as_addr = (uo == Op::Load && f.arg(us, 0) == v)
                            || (uo == Op::Store && f.arg(us, 0) == v && f.arg(us, 1) != v)
                            || (uo == Op::Add
                                && inline[us as usize]
                                && f.cst(f.arg(us, 1)).is_some());
                        if !as_addr || live.blk[us as usize] != b {
                            ok = false;
                            break;
                        }
                        let rp = if inline[us as usize] {
                            root_pos[us as usize]
                        } else {
                            live.pos[us as usize]
                        };
                        if rp == i32::MAX {
                            ok = false;
                            break;
                        }
                        far = far.max(rp);
                    }
                    if ok {
                        for &a in args {
                            if a != NOV
                                && !is_leaf_const(f.op(a))
                                && class_size[a as usize] > 1
                                && redefined(b, var_of[a as usize], i as i32, far)
                            {
                                ok = false;
                            }
                        }
                    }
                    if ok {
                        inline[v as usize] = true;
                        root_pos[v as usize] = far;
                        depth[v as usize] = 2;
                    }
                }
                continue;
            }
            let usr = user[v as usize];
            let ub = user_block[v as usize];
            if usr != NOV && f.op(usr) == Op::Phi {
                continue;
            }
            // Where will the expression finally be evaluated?
            let (rp, d) = if usr == NOV {
                (len, 0)
            } else if inline[usr as usize] {
                (root_pos[usr as usize], depth[usr as usize] + 1)
            } else {
                (live.pos[usr as usize], 0)
            };
            if d > 24 {
                continue;
            }
            // (A cast of a never-reassigned value costs nothing to repeat anywhere.)
            let free_cast = is_cast(op)
                && args
                    .first()
                    .map(|&a| is_leaf_const(f.op(a)) || is_named_leaf(f.op(a)))
                    .unwrap_or(false);
            let same_loop = ub == b || loop_of.get(ub as usize) == loop_of.get(bi) || free_cast;
            if pure && singleton_args && same_loop {
                // Operands are assigned exactly once: the computation can move freely.
                inline[v as usize] = true;
                root_pos[v as usize] = if ub == b { rp } else { i32::MAX };
                depth[v as usize] = d;
                continue;
            }
            if ub != b || rp == i32::MAX {
                continue;
            }
            let i32i = i as i32;
            let rpc = rp.min(len) as usize;
            let mut ok = true;
            for &a in args {
                if a == NOV || is_leaf_const(f.op(a)) {
                    continue;
                }
                if class_size[a as usize] > 1 && redefined(b, var_of[a as usize], i32i, rp) {
                    ok = false;
                    break;
                }
                // If moving this value would strand one of its own single-use
                // operands as a temporary, keep the whole expression here instead.
                if class_size[a as usize] == 1
                    && uses[a as usize] == 1
                    && live.blk[a as usize] == b
                    && is_pure(f.op(a))
                {
                    let pa = live.pos[a as usize];
                    for &x in f.insts[a as usize].args.as_slice() {
                        if x != NOV
                            && !is_leaf_const(f.op(x))
                            && class_size[x as usize] > 1
                            && redefined(b, var_of[x as usize], pa, rp)
                        {
                            ok = false;
                        }
                    }
                    if !ok {
                        break;
                    }
                }
            }
            if ok && op == Op::Load {
                ok = wr[rpc] - wr[i + 1] == 0;
            }
            if ok && matches!(op, Op::Call | Op::IntrinSE(_)) {
                ok = any[rpc] - any[i + 1] == 0;
            }
            if ok && op == Op::RetF {
                ok = false;
            }
            if ok {
                inline[v as usize] = true;
                root_pos[v as usize] = rp;
                depth[v as usize] = d;
            }
        }
    }

    // ---- G/H. statements ----
    struct Build<'b> {
        f: &'b Func,
        inline: &'b [bool],
        var_of: &'b [u32],
    }
    impl<'b> Build<'b> {
        fn expr(&self, v: V, addrs: &mut Vec<u64>) -> Expr {
            let i = &self.f.insts[v as usize];
            if is_leaf_const(i.op) {
                return Expr {
                    op: i.op,
                    ty: i.ty,
                    args: Vec::new(),
                    src: v,
                };
            }
            if !self.inline[v as usize] {
                return Expr {
                    op: Op::Var(self.var_of[v as usize]),
                    ty: i.ty,
                    args: Vec::new(),
                    src: v,
                };
            }
            self.tree(v, addrs)
        }
        fn tree(&self, v: V, addrs: &mut Vec<u64>) -> Expr {
            let i = &self.f.insts[v as usize];
            if i.addr != 0 {
                addrs.push(i.addr);
            }
            let args = i
                .args
                .as_slice()
                .iter()
                .filter(|a| **a != NOV)
                .map(|&a| self.expr(a, addrs))
                .collect();
            Expr {
                op: i.op,
                ty: i.ty,
                args,
                src: v,
            }
        }
    }
    let bld = Build {
        f,
        inline: &inline,
        var_of: &var_of,
    };
    let fin = |mut a: Vec<u64>| -> Vec<u64> {
        a.sort_unstable();
        a.dedup();
        a
    };
    let mut blocks: Vec<LBlock> = Vec::with_capacity(nb);
    for bi in 0..nb {
        let mut stmts: Vec<Node> = Vec::new();
        for &v in &f.blocks[bi].insts {
            let ins = &f.insts[v as usize];
            let op = ins.op;
            if is_leaf_const(op)
                || is_named_leaf(op)
                || op == Op::Phi
                || op == Op::AsmOut(0)
                || matches!(op, Op::AsmOut(_))
            {
                continue;
            }
            if inline[v as usize] {
                continue;
            }
            let mut addrs = Vec::new();
            match op {
                Op::Copy => {
                    let s = f.arg(v, 0);
                    if var_of[s as usize] != NO_HINT && var_of[s as usize] == var_of[v as usize] {
                        continue;
                    }
                    if ins.addr != 0 {
                        addrs.push(ins.addr);
                    }
                    let e = bld.expr(s, &mut addrs);
                    stmts.push(Node::new(Stmt::Assign(var_of[v as usize], e), fin(addrs)));
                }
                Op::Store => {
                    addrs.push(ins.addr);
                    let a = bld.expr(f.arg(v, 0), &mut addrs);
                    let val = bld.expr(f.arg(v, 1), &mut addrs);
                    stmts.push(Node::new(Stmt::Store(a, val), fin(addrs)));
                }
                Op::Asm(t) => {
                    addrs.push(ins.addr);
                    let locs = f.asm_ins.get(&v).cloned().unwrap_or_default();
                    let mut ins_e = Vec::new();
                    for (k, &a) in ins.args.as_slice().iter().enumerate() {
                        let l = locs.get(k).copied().unwrap_or(0);
                        ins_e.push((l, bld.expr(a, &mut addrs)));
                    }
                    stmts.push(Node::new(
                        Stmt::Asm {
                            text: t,
                            ins: ins_e,
                            outs: Vec::new(),
                        },
                        fin(addrs),
                    ));
                }
                _ => {
                    let e = bld.tree(v, &mut addrs);
                    if uses[v as usize] == 0 {
                        if matches!(op, Op::Call | Op::IntrinSE(_)) {
                            stmts.push(Node::new(Stmt::Eval(e), fin(addrs)));
                        }
                    } else {
                        stmts.push(Node::new(Stmt::Assign(var_of[v as usize], e), fin(addrs)));
                    }
                }
            }
        }
        // Outputs of unlifted instructions attach to their asm statement.
        for &v in &f.blocks[bi].insts {
            if let Op::AsmOut(loc) = f.insts[v as usize].op {
                if uses[v as usize] == 0 {
                    continue;
                }
                let a = f.arg(v, 0);
                let Op::Asm(t) = f.op(a) else { continue };
                let addr = f.insts[a as usize].addr;
                if let Some(nd) = stmts.iter_mut().find(|nd| {
                    matches!(&nd.s, Stmt::Asm { text, .. } if *text == t)
                        && nd.addrs.contains(&addr)
                }) {
                    if let Stmt::Asm { outs, .. } = &mut nd.s {
                        outs.push((loc, var_of[v as usize]));
                    }
                }
            }
        }
        let mut taddrs = vec![f.blocks[bi].term_addr];
        let term = match &f.blocks[bi].term {
            Term::Jump(t) => LTerm::Jump(*t),
            Term::Cond(c, t, e) => LTerm::Cond(bld.expr(*c, &mut taddrs), *t, *e),
            Term::Switch {
                idx,
                cases,
                default,
            } => LTerm::Switch(bld.expr(*idx, &mut taddrs), cases.clone(), *default),
            Term::Ret(a, _, _) => LTerm::Ret(if *a == NOV {
                None
            } else {
                Some(bld.expr(*a, &mut taddrs))
            }),
            Term::IndJump(t) => LTerm::IndJump(bld.expr(*t, &mut taddrs)),
            Term::Trap | Term::None => LTerm::Trap,
        };
        blocks.push(LBlock {
            start: f.blocks[bi].start,
            stmts,
            term,
            term_addr: f.blocks[bi].term_addr,
            term_addrs: fin(taddrs),
        });
    }
    Lowered {
        blocks,
        var_of,
        var_members,
        var_ty,
        var_hint,
        coalescing_skipped: too_big,
    }
}
