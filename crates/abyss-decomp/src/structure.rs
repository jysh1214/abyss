//! Control-flow structuring.
//!
//! The lowered CFG is first simplified (empty-block threading, straight-line merging,
//! short-circuit conditions, bounds check + jump table → one switch). Structured code
//! is then emitted along the dominator tree: a block with one forward predecessor is
//! emitted inside the branch that reaches it, a merge point is emitted after the
//! construct of its immediate dominator, a natural loop becomes `while (1) { ... }`
//! followed by its exit targets. Every edge is realised as fall-through, `break`,
//! `continue`, a duplicated small `return`, or `goto`; that is what keeps irreducible
//! and otherwise odd graphs correct. Post-passes turn the result into `while`,
//! `do`/`while`, `for` and flattened early exits.

use crate::ast::*;
use crate::ir::*;
use crate::pipeline::SwitchInfo;
use crate::ssa::{graph_dom, NOB};
use std::collections::HashMap;

pub(crate) struct Structured {
    pub body: Vec<Node>,
    pub depth_limited: bool,
}

fn retarget(t: &mut LTerm, from: B, to: B) {
    match t {
        LTerm::Jump(x) => {
            if *x == from {
                *x = to
            }
        }
        LTerm::Cond(_, a, b) => {
            if *a == from {
                *a = to
            }
            if *b == from {
                *b = to
            }
        }
        LTerm::Switch(_, cases, d) => {
            for (_, x) in cases.iter_mut() {
                if *x == from {
                    *x = to
                }
            }
            if let Some(x) = d {
                if *x == from {
                    *x = to
                }
            }
        }
        _ => {}
    }
}

fn lor(a: Expr, b: Expr) -> Expr {
    Expr {
        op: Op::LOr,
        ty: Ty::I1,
        args: vec![a, b],
        src: NOV,
    }
}
fn land(a: Expr, b: Expr) -> Expr {
    Expr {
        op: Op::LAnd,
        ty: Ty::I1,
        args: vec![a, b],
        src: NOV,
    }
}

/// The same expression, whatever value each was folded from.
fn same_expr(a: &Expr, b: &Expr) -> bool {
    a.op == b.op && a.ty == b.ty && a.args.len() == b.args.len() && a.args.iter().zip(b.args.iter()).all(|(x, y)| same_expr(x, y))
}

/// The same statement, whatever instructions each came from.
fn same_stmt(a: &Node, b: &Node) -> bool {
    match (&a.s, &b.s) {
        (Stmt::Assign(x, e), Stmt::Assign(y, f)) => x == y && same_expr(e, f),
        (Stmt::Store(p, e), Stmt::Store(q, f)) => same_expr(p, q) && same_expr(e, f),
        (Stmt::Eval(e), Stmt::Eval(f)) => same_expr(e, f),
        _ => false,
    }
}

/// Undo the copying of a test into the paths that lead to it.
///
/// Compilers thread jumps: where a block ends by falling into `x = ...; if (c) A else B`,
/// they let the block end in its own copy of those statements and that test. As two
/// tests with the same targets these are two ways to A and two to B, and one of each is
/// a `goto`. A block that ends in exactly what another short block consists of goes to
/// that block instead.
fn merge_repeated_tests(blocks: &mut [LBlock], entry: B, reach: &[bool]) -> bool {
    const MAX_STMTS: usize = 4;
    let n = blocks.len();
    // Short blocks that end in a test, by the targets of the test.
    let mut tests: HashMap<(B, B), Vec<B>> = HashMap::new();
    for y in 0..n {
        if !reach[y] || y as B == entry || blocks[y].stmts.len() > MAX_STMTS {
            continue;
        }
        if !blocks[y].stmts.iter().all(|n| matches!(n.s, Stmt::Assign(..) | Stmt::Store(..) | Stmt::Eval(_))) {
            continue;
        }
        if let LTerm::Cond(_, t, f) = &blocks[y].term {
            if t != f && *t != y as B && *f != y as B {
                tests.entry((*t, *f)).or_default().push(y as B);
            }
        }
    }
    if tests.is_empty() {
        return false;
    }
    let mut changed = false;
    // A block that was shortened, or that others now jump to, is left alone for the
    // rest of this round.
    let mut settled = vec![false; n];
    for x in 0..n {
        if !reach[x] || settled[x] {
            continue;
        }
        let LTerm::Cond(c, t, f) = &blocks[x].term else { continue };
        let mut found = None;
        'search: for (key, negated) in [((*t, *f), false), ((*f, *t), true)] {
            for &y in tests.get(&key).map(|v| v.as_slice()).unwrap_or(&[]) {
                let (yi, k) = (y as usize, blocks[y as usize].stmts.len());
                // The other block must be all of the shared end and this one more.
                if yi == x || blocks[x].stmts.len() <= k || (settled[yi] && blocks[yi].stmts.len() != k) {
                    continue;
                }
                let LTerm::Cond(cy, _, _) = &blocks[yi].term else { continue };
                let same_test = if negated { same_expr(&c.clone().negate(), cy) } else { same_expr(c, cy) };
                let tail = &blocks[x].stmts[blocks[x].stmts.len() - k..];
                if same_test && tail.iter().zip(blocks[yi].stmts.iter()).all(|(a, b)| same_stmt(a, b)) {
                    found = Some((y, k));
                    break 'search;
                }
            }
        }
        if let Some((y, k)) = found {
            let keep = blocks[x].stmts.len() - k;
            blocks[x].stmts.truncate(keep);
            blocks[x].term = LTerm::Jump(y);
            settled[x] = true;
            settled[y as usize] = true;
            changed = true;
        }
    }
    changed
}

/// CFG clean-up before structuring. Returns the entry block.
fn simplify_cfg(blocks: &mut [LBlock], switches: &HashMap<u64, SwitchInfo>) -> B {
    let n = blocks.len();
    let mut entry: B = 0;
    if n == 0 {
        return 0;
    }
    let empty_jump = |b: &LBlock| -> Option<B> {
        match b.term {
            LTerm::Jump(t) if b.stmts.is_empty() => Some(t),
            _ => None,
        }
    };
    for _round in 0..64 {
        let mut changed = false;
        // Skip an empty entry.
        for _ in 0..n {
            match empty_jump(&blocks[entry as usize]) {
                Some(t) if t != entry => entry = t,
                _ => break,
            }
        }
        // Thread jumps through empty blocks.
        for x in 0..n {
            let succs = blocks[x].succs();
            for s in succs {
                let mut t = s;
                let mut hops = 0;
                while let Some(nx) = empty_jump(&blocks[t as usize]) {
                    if nx == t || hops > 32 {
                        break;
                    }
                    t = nx;
                    hops += 1;
                }
                if t != s {
                    retarget(&mut blocks[x].term, s, t);
                    changed = true;
                }
            }
            if let LTerm::Cond(c, a, b) = &blocks[x].term {
                if a == b {
                    let t = *a;
                    if c.has_call() {
                        let e = c.clone();
                        let addrs = blocks[x].term_addrs.clone();
                        blocks[x].stmts.push(Node::new(Stmt::Eval(e), addrs));
                    }
                    blocks[x].term = LTerm::Jump(t);
                    changed = true;
                }
            }
        }
        // Reachability and predecessor counts.
        let mut reach = vec![false; n];
        let mut st = vec![entry];
        reach[entry as usize] = true;
        let mut npred = vec![0u32; n];
        while let Some(b) = st.pop() {
            for s in blocks[b as usize].succs() {
                npred[s as usize] += 1;
                if !reach[s as usize] {
                    reach[s as usize] = true;
                    st.push(s);
                }
            }
        }
        for x in 0..n {
            if !reach[x] {
                continue;
            }
            // Straight-line merging.
            loop {
                let LTerm::Jump(s) = blocks[x].term else {
                    break;
                };
                if s as usize == x || s == entry || npred[s as usize] != 1 {
                    break;
                }
                let mut tail = std::mem::take(&mut blocks[s as usize].stmts);
                let term = std::mem::replace(&mut blocks[s as usize].term, LTerm::Trap);
                let taddrs = std::mem::take(&mut blocks[s as usize].term_addrs);
                let taddr = blocks[s as usize].term_addr;
                blocks[x].stmts.append(&mut tail);
                blocks[x].term = term;
                blocks[x].term_addrs = taddrs;
                blocks[x].term_addr = taddr;
                reach[s as usize] = false;
                changed = true;
            }
            // Bounds check + jump table.
            if let LTerm::Cond(_, t, f) = &blocks[x].term {
                let (t, f) = (*t, *f);
                for (inr, dfl) in [(t, f), (f, t)] {
                    if inr as usize == x
                        || npred[inr as usize] != 1
                        || !blocks[inr as usize].stmts.is_empty()
                    {
                        continue;
                    }
                    let LTerm::Switch(_, _, None) = &blocks[inr as usize].term else {
                        continue;
                    };
                    let Some(sw) = switches.get(&blocks[inr as usize].term_addr) else {
                        continue;
                    };
                    let Some((baddr, default_taken)) = sw.bound else {
                        continue;
                    };
                    if baddr != blocks[x].term_addr || (default_taken != (dfl == t)) {
                        continue;
                    }
                    let term = std::mem::replace(&mut blocks[inr as usize].term, LTerm::Trap);
                    if let LTerm::Switch(idx, cases, _) = term {
                        let mut ta = std::mem::take(&mut blocks[inr as usize].term_addrs);
                        blocks[x].term_addrs.append(&mut ta);
                        blocks[x].term_addrs.sort_unstable();
                        blocks[x].term_addrs.dedup();
                        blocks[x].term = LTerm::Switch(idx, cases, Some(dfl));
                        reach[inr as usize] = false;
                        changed = true;
                    }
                    break;
                }
            }
            // Short-circuit conditions.
            loop {
                let LTerm::Cond(_, t, f) = &blocks[x].term else {
                    break;
                };
                let (t, f) = (*t, *f);
                let mut done = false;
                for y in [f, t] {
                    if y as usize == x
                        || y == entry
                        || npred[y as usize] != 1
                        || !blocks[y as usize].stmts.is_empty()
                    {
                        continue;
                    }
                    let LTerm::Cond(_, t2, f2) = &blocks[y as usize].term else {
                        continue;
                    };
                    let (t2, f2) = (*t2, *f2);
                    if t2 == y || f2 == y || t2 == f2 {
                        continue;
                    }
                    // (combine as OR?, negate second?, new true target, new false target)
                    let plan = if y == f && t2 == t {
                        Some((true, false, t, f2))
                    } else if y == f && f2 == t {
                        Some((true, true, t, t2))
                    } else if y == t && f2 == f {
                        Some((false, false, t2, f))
                    } else if y == t && t2 == f {
                        Some((false, true, f2, f))
                    } else {
                        None
                    };
                    let Some((is_or, neg, nt, nf)) = plan else {
                        continue;
                    };
                    let yterm = std::mem::replace(&mut blocks[y as usize].term, LTerm::Trap);
                    let xterm = std::mem::replace(&mut blocks[x].term, LTerm::Trap);
                    if let (LTerm::Cond(c1, _, _), LTerm::Cond(c2, _, _)) = (xterm, yterm) {
                        let c2 = if neg { c2.negate() } else { c2 };
                        let c = if is_or { lor(c1, c2) } else { land(c1, c2) };
                        let mut ta = std::mem::take(&mut blocks[y as usize].term_addrs);
                        blocks[x].term_addrs.append(&mut ta);
                        blocks[x].term_addrs.sort_unstable();
                        blocks[x].term_addrs.dedup();
                        blocks[x].term = LTerm::Cond(c, nt, nf);
                        reach[y as usize] = false;
                        changed = true;
                        done = true;
                    }
                    break;
                }
                if !done {
                    break;
                }
            }
        }
        if merge_repeated_tests(blocks, entry, &reach) {
            changed = true;
        }
        if !changed {
            break;
        }
    }
    entry
}

/// A statement that is cheap and harmless to repeat: plain data flow without a call.
fn repeatable(n: &Node) -> bool {
    match &n.s {
        Stmt::Assign(_, e) | Stmt::Eval(e) => !e.has_call(),
        Stmt::Store(a, v) => !a.has_call() && !v.has_call(),
        _ => false,
    }
}

/// Give every predecessor its own copy of a small block that sits between two merge
/// points of the same dominator.
///
/// Compilers merge equal tails, and leaving SSA puts the copies for a phi in a block of
/// their own; either way a few assignments end up shared by several paths (`x = 0;`
/// before a join that other paths reach with another `x`). As one block it is a merge
/// point in front of the real one, and every path that does not go through it has to
/// jump over it: a `goto`. Copied into its predecessors it is ordinary code at the end of
/// each branch, and the join behind it is the only merge point left.
///
/// Returns true if the graph changed (new blocks are appended, the original is left
/// without predecessors).
fn split_bridges(blocks: &mut Vec<LBlock>, entry: B) -> bool {
    const MAX_STMTS: usize = 3;
    const MAX_PREDS: usize = 6;
    let n = blocks.len();
    let succs: Vec<Vec<B>> = blocks.iter().map(|b| b.succs()).collect();
    let (rpo, idom) = graph_dom(&succs, entry);
    let mut preds: Vec<Vec<B>> = vec![Vec::new(); n];
    for &b in &rpo {
        for &s in &succs[b as usize] {
            if !preds[s as usize].contains(&b) {
                preds[s as usize].push(b);
            }
        }
    }
    // Does `a` dominate `b`? Walks the dominator chain, which is short.
    let dominates = |a: B, mut b: B| -> bool {
        for _ in 0..n {
            if b == a {
                return true;
            }
            let up = idom[b as usize];
            if up == NOB || up == b {
                return false;
            }
            b = up;
        }
        false
    };
    // The innermost loop each block is in (its header), or NOB. A block that several
    // jumps out of a loop share must stay one block: as one it is where `break` goes, as
    // several it is several ways out, and only one of those can be the `break`.
    let mut loop_of = vec![NOB; n];
    {
        let mut bodies: Vec<(B, Vec<bool>, u32)> = Vec::new();
        for &h in &rpo {
            let latches: Vec<B> = preds[h as usize].iter().copied().filter(|&p| dominates(h, p)).collect();
            if latches.is_empty() {
                continue;
            }
            let mut inb = vec![false; n];
            inb[h as usize] = true;
            let mut size = 1u32;
            let mut st = Vec::new();
            for l in latches {
                if !inb[l as usize] {
                    inb[l as usize] = true;
                    size += 1;
                    st.push(l);
                }
            }
            while let Some(b) = st.pop() {
                for &p in &preds[b as usize] {
                    if !inb[p as usize] && dominates(h, p) {
                        inb[p as usize] = true;
                        size += 1;
                        st.push(p);
                    }
                }
            }
            bodies.push((h, inb, size));
            if bodies.len() as u64 * n as u64 > 4_000_000 {
                // Too many loops to tell them apart cheaply: leave such a graph alone.
                return false;
            }
        }
        bodies.sort_by_key(|x| std::cmp::Reverse(x.2));
        for (h, inb, _) in &bodies {
            for &b in &rpo {
                if inb[b as usize] {
                    loop_of[b as usize] = *h;
                }
            }
        }
    }
    // Bounded growth, and one change per neighbourhood and round: the dominator tree
    // above is that of the graph before any change.
    let mut budget = 24 + n / 4;
    let mut touched = vec![false; n];
    let mut changed = false;
    for &z in &rpo {
        let zi = z as usize;
        if z == entry || touched[zi] {
            continue;
        }
        let LTerm::Jump(u) = blocks[zi].term else { continue };
        let blk = &blocks[zi];
        if u == z || u == entry || touched[u as usize] || blk.stmts.is_empty() || blk.stmts.len() > MAX_STMTS {
            continue;
        }
        if !blk.stmts.iter().all(repeatable) {
            continue;
        }
        let ps = preds[zi].clone();
        if ps.len() < 2 || ps.len() > MAX_PREDS || ps.len() > budget || ps.iter().any(|&p| touched[p as usize]) {
            continue;
        }
        // Two merge points of one dominator, the block leading from the first to the
        // second; and no loop through the block.
        if idom[zi] == NOB || idom[u as usize] != idom[zi] || preds[u as usize].len() < 2 {
            continue;
        }
        if ps.iter().any(|&p| dominates(z, p)) {
            continue;
        }
        if ps.iter().any(|&p| loop_of[p as usize] != loop_of[zi]) {
            continue;
        }
        for &p in &ps {
            let copy = LBlock {
                start: blocks[zi].start,
                stmts: blocks[zi].stmts.clone(),
                term: LTerm::Jump(u),
                term_addr: blocks[zi].term_addr,
                term_addrs: blocks[zi].term_addrs.clone(),
            };
            let id = blocks.len() as B;
            blocks.push(copy);
            retarget(&mut blocks[p as usize].term, z, id);
            touched[p as usize] = true;
        }
        touched[zi] = true;
        touched[u as usize] = true;
        budget -= ps.len();
        changed = true;
    }
    changed
}

#[derive(Clone, Copy)]
struct Cx {
    /// Block that textually follows; reaching it needs no statement.
    next: Option<B>,
    /// Target of `break` in the innermost breakable construct.
    brk: Option<B>,
    /// Header of the innermost loop (`continue` target).
    cont: Option<B>,
    /// Innermost loop whose body is being emitted (NOB at top level).
    region: B,
}

#[derive(PartialEq)]
enum Edge {
    Fall,
    Continue,
    Break,
    Inline,
    /// The target is a way out of the loop being emitted that nothing else reaches and
    /// that never comes back: it is written at the jump to it, inside the loop.
    InlineExit,
    Dup,
    Goto,
}

struct S<'a> {
    blocks: &'a [LBlock],
    succs: Vec<Vec<B>>,
    idom: Vec<B>,
    order: Vec<u32>,
    children: Vec<Vec<B>>,
    subtree: Vec<u32>,
    din: Vec<u32>,
    dout: Vec<u32>,
    is_header: Vec<bool>,
    loop_of: Vec<B>,
    loop_parent: Vec<B>,
    fwd_preds: Vec<u32>,
    exits: Vec<Vec<B>>,
    /// For a loop header: where `break` goes. That is the way out that is followed by
    /// the rest of the code, not necessarily one the loop dominates.
    follow: Vec<Option<B>>,
    /// Blocks from which no path leads anywhere but into what they dominate: code that
    /// ends in returns.
    closed: Vec<bool>,
    /// Ways out of a loop that are written at the jump to them (see `Edge::InlineExit`).
    exit_inline: Vec<bool>,
    emitted: Vec<bool>,
    referenced: Vec<bool>,
    depth: u32,
    depth_limited: bool,
    pending: Vec<B>,
}

const MAX_DEPTH: u32 = 120;

thread_local! {
    /// Why each `goto` was emitted, counted per thread: a diagnostic for work on the
    /// structuring, read through [`goto_reasons`].
    static GOTO_REASONS: std::cell::RefCell<std::collections::BTreeMap<&'static str, u64>> = const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}

/// The reasons counted so far on this thread, and how often each occurred.
pub fn goto_reasons() -> Vec<(&'static str, u64)> {
    GOTO_REASONS.with(|r| r.borrow().iter().map(|(k, v)| (*k, *v)).collect())
}

impl<'a> S<'a> {
    fn dominates(&self, a: B, b: B) -> bool {
        self.idom[a as usize] != NOB
            && self.idom[b as usize] != NOB
            && self.din[a as usize] <= self.din[b as usize]
            && self.dout[b as usize] <= self.dout[a as usize]
    }

    fn in_region(&self, c: B, region: B) -> bool {
        if self.is_header[c as usize] {
            self.loop_parent[c as usize] == region
        } else {
            self.loop_of[c as usize] == region
        }
    }

    /// A short run of blocks ending in a return or trap (`x = -1; return x;` split
    /// over two blocks counts): cheap to repeat at every jump to it.
    fn exit_chain(&self, b: B) -> Option<Vec<B>> {
        let mut chain = Vec::new();
        let mut cur = b;
        let mut stmts = 0;
        for _ in 0..3 {
            let blk = &self.blocks[cur as usize];
            if self.is_header[cur as usize] || chain.contains(&cur) {
                return None;
            }
            stmts += blk.stmts.len();
            if stmts > 3
                || blk
                    .stmts
                    .iter()
                    .any(|n| !matches!(n.s, Stmt::Assign(..) | Stmt::Store(..) | Stmt::Eval(_)))
            {
                return None;
            }
            chain.push(cur);
            match blk.term {
                LTerm::Ret(_) | LTerm::Trap => return Some(chain),
                LTerm::Jump(t) => cur = t,
                _ => return None,
            }
        }
        None
    }

    fn small_exit(&self, b: B) -> bool {
        self.exit_chain(b).is_some()
    }

    /// If loop `h` has a single latch block that several paths reach, that only
    /// holds a few plain statements, and that either loops unconditionally or leaves
    /// to `after`, return it with the condition for another round.
    fn latch_step(&self, h: B, after: Option<B>) -> Option<(B, Option<Expr>)> {
        let mut latch: Option<B> = None;
        for (p, ss) in self.succs.iter().enumerate() {
            let p = p as B;
            if self.idom[p as usize] == NOB || !ss.contains(&h) || !self.dominates(h, p) {
                continue;
            }
            if latch.is_some() {
                return None;
            }
            latch = Some(p);
        }
        let l = latch?;
        if l == h
            || self.is_header[l as usize]
            || self.loop_of[l as usize] != h
            || self.fwd_preds[l as usize] < 2
            || self.emitted[l as usize]
        {
            return None;
        }
        let blk = &self.blocks[l as usize];
        if blk.stmts.is_empty()
            || blk.stmts.len() > 3
            || blk
                .stmts
                .iter()
                .any(|n| !matches!(n.s, Stmt::Assign(..) | Stmt::Store(..) | Stmt::Eval(_)))
        {
            return None;
        }
        // Nothing else may hang off the latch inside the loop.
        if self.children[l as usize]
            .iter()
            .any(|&c| self.in_region(c, h))
        {
            return None;
        }
        // `continue` must mean this loop at every jump to the latch: none of them may
        // come from inside a nested loop.
        for (p, ss) in self.succs.iter().enumerate() {
            if ss.contains(&l) && self.idom[p] != NOB && self.loop_of[p] != h {
                return None;
            }
        }
        match &blk.term {
            LTerm::Jump(t) if *t == h => Some((l, None)),
            LTerm::Cond(c, t, f) if *t == h && Some(*f) == after && *f != h => {
                Some((l, Some(c.clone())))
            }
            LTerm::Cond(c, t, f) if *f == h && Some(*t) == after && *t != h => {
                Some((l, Some(c.clone().negate())))
            }
            _ => None,
        }
    }

    fn inlineable(&self, src: B, t: B, cx: &Cx) -> bool {
        !self.emitted[t as usize]
            && self.idom[t as usize] == src
            && t != src
            && self.fwd_preds[t as usize] == 1
            && !self.dominates(t, src)
            && self.in_region(t, cx.region)
    }

    fn region_of(&self, b: B) -> B {
        if self.is_header[b as usize] {
            self.loop_parent[b as usize]
        } else {
            self.loop_of[b as usize]
        }
    }

    fn exit_inlineable(&self, src: B, t: B) -> bool {
        self.exit_inline[t as usize] && !self.emitted[t as usize] && self.idom[t as usize] == src && t != src
    }

    /// Choose where `break` goes for every loop, and which other ways out are written
    /// inside the loop.
    ///
    /// A loop can be left to several places. One of them can be reached with `break`;
    /// a small one that only returns is repeated at each jump to it; one that a single
    /// jump reaches and that never rejoins the rest can be written at that jump. Any
    /// other needs a `goto`. So `break` is given to a way out that would otherwise
    /// need one: the code the function goes on with after the loop.
    fn choose_follows(&mut self, rpo: &[B], bodies: &[(B, Vec<bool>, u32)]) {
        for (h, inb, _) in bodies {
            // Targets of the edges that leave the loop, with how many edges each has.
            let mut targets: Vec<(B, u32)> = Vec::new();
            for &p in rpo {
                if !inb[p as usize] {
                    continue;
                }
                for &s in &self.succs[p as usize] {
                    if inb[s as usize] {
                        continue;
                    }
                    match targets.iter_mut().find(|(t, _)| *t == s) {
                        Some((_, count)) => *count += 1,
                        None => targets.push((s, 1)),
                    }
                }
            }
            // Ways out that only this loop reaches, by one jump, and that end in returns.
            let lone = |s: &Self, t: B| {
                s.closed[t as usize] && s.fwd_preds[t as usize] == 1 && inb[s.idom[t as usize] as usize] && !s.is_header[t as usize]
            };
            // 0: needs a goto unless it is the follow; 1: can be written at its jump;
            // 2: small enough to repeat.
            let class = |s: &Self, t: B| if s.small_exit(t) { 2 } else if lone(s, t) { 1 } else { 0 };
            let best = targets.iter().copied().min_by_key(|&(t, count)| {
                let c = class(self, t);
                let size = self.subtree[t as usize];
                // Among the ones that need a goto: the most jumps, then the earliest.
                // Among the lone ones: the largest stays outside the loop.
                let within = if c == 1 { u32::MAX - size } else { u32::MAX - count };
                (c, within, self.order[t as usize])
            });
            let follow = best.map(|(t, _)| t);
            self.follow[*h as usize] = follow;
            for (t, _) in targets {
                if Some(t) != follow && lone(self, t) && !self.small_exit(t) {
                    self.exit_inline[t as usize] = true;
                }
            }
        }
    }

    fn edge(&self, src: B, t: B, cx: &Cx) -> Edge {
        if Some(t) == cx.next {
            Edge::Fall
        } else if Some(t) == cx.cont {
            Edge::Continue
        } else if Some(t) == cx.brk {
            Edge::Break
        } else if self.inlineable(src, t, cx) && self.depth < MAX_DEPTH {
            Edge::Inline
        } else if self.exit_inlineable(src, t) && self.depth < MAX_DEPTH {
            Edge::InlineExit
        } else if self.small_exit(t) {
            Edge::Dup
        } else {
            Edge::Goto
        }
    }

    fn term_node(&self, b: B) -> Option<Node> {
        let blk = &self.blocks[b as usize];
        let addrs = blk.term_addrs.clone();
        match &blk.term {
            LTerm::Ret(e) => Some(Node::new(Stmt::Return(e.clone()), addrs)),
            LTerm::IndJump(e) => Some(Node::new(Stmt::IndJump(e.clone()), addrs)),
            LTerm::Trap => Some(Node::new(Stmt::Unreachable, Vec::new())),
            _ => None,
        }
    }

    /// Realise the edge `src -> t`.
    fn branch(&mut self, src: B, t: B, cx: &Cx) -> Vec<Node> {
        match self.edge(src, t, cx) {
            Edge::Fall => {
                self.referenced[t as usize] = true;
                Vec::new()
            }
            Edge::Continue => vec![Node::new(Stmt::Continue, Vec::new())],
            Edge::Break => {
                self.referenced[t as usize] = true;
                vec![Node::new(Stmt::Break, Vec::new())]
            }
            Edge::Inline => self.tree(t, cx, false),
            Edge::InlineExit => {
                // Written inside the loop, but it is code of the region around the loop:
                // what it dominates is found there. Nothing in it jumps to the loop's
                // `break` or `continue` targets or falls out of its end, because it is
                // closed.
                let ecx = Cx {
                    region: self.region_of(t),
                    ..*cx
                };
                self.tree(t, &ecx, false)
            }
            Edge::Dup => {
                let mut v = Vec::new();
                for c in self.exit_chain(t).unwrap_or_default() {
                    v.extend(self.blocks[c as usize].stmts.iter().cloned());
                    if let Some(n) = self.term_node(c) {
                        v.push(n);
                    }
                }
                v
            }
            Edge::Goto => {
                let why = self.goto_reason(src, t, cx);
                GOTO_REASONS.with(|r| *r.borrow_mut().entry(why).or_insert(0) += 1);
                self.referenced[t as usize] = true;
                if !self.emitted[t as usize] && self.inlineable(src, t, cx) {
                    // Depth limit hit: the block is emitted later at top level.
                    self.depth_limited = true;
                    self.pending.push(t);
                }
                vec![Node::new(Stmt::Goto(t), Vec::new())]
            }
        }
    }

    /// What kind of edge had to become a `goto`.
    fn goto_reason(&self, src: B, t: B, cx: &Cx) -> &'static str {
        let region_of = |b: B| if self.is_header[b as usize] { self.loop_parent[b as usize] } else { self.loop_of[b as usize] };
        if self.inlineable(src, t, cx) {
            return "depth limit";
        }
        // Loops around the source, innermost first.
        let mut around = Vec::new();
        let mut l = self.loop_of[src as usize];
        let mut guard = 0;
        while l != NOB && guard < 64 {
            around.push(l);
            l = self.loop_parent[l as usize];
            guard += 1;
        }
        if around.contains(&t) {
            return if Some(t) == around.first().copied() { "to this loop's header, where continue means a latch" } else { "continue of an outer loop" };
        }
        if self.emitted[t as usize] {
            return "backward, not a loop (irreducible or shared code)";
        }
        let leaves = around.iter().position(|&h| region_of(t) == self.loop_parent[h as usize] || !around.contains(&region_of(t)) && region_of(t) != self.loop_of[src as usize]);
        let single = self.fwd_preds[t as usize] == 1;
        let small = self.subtree[t as usize] <= 3;
        match (leaves, region_of(t) == cx.region) {
            (_, true) if single => "same region, one predecessor, not dominated by the source",
            (_, true) => "forward to a merge point that is not next",
            (Some(0), _) if single && small => "loop exit, one predecessor, small",
            (Some(0), _) if single => "loop exit, one predecessor, large",
            (Some(0), _) => "loop exit shared by several jumps",
            (Some(_), _) => "leaves more than one loop",
            (None, _) => "other",
        }
    }

    fn merges(&self, b: B, region: B) -> Vec<B> {
        let mut v: Vec<B> = self.children[b as usize]
            .iter()
            .copied()
            .filter(|&c| {
                self.fwd_preds[c as usize] >= 2
                    && self.in_region(c, region)
                    && !self.emitted[c as usize]
            })
            .collect();
        v.sort_by_key(|&c| self.order[c as usize]);
        v
    }

    /// Emit `x`, everything it dominates inside the current region, and the merge
    /// points that follow. `body`: `x` is a loop header whose body is being emitted.
    fn tree(&mut self, x: B, cx: &Cx, body: bool) -> Vec<Node> {
        self.depth += 1;
        let mut out: Vec<Node> = Vec::new();
        let mut todo: Vec<(B, Option<B>, bool)> = vec![(x, cx.next, body)];
        while let Some((b, nxt, as_body)) = todo.pop() {
            if self.emitted[b as usize] {
                // Should not happen; stay correct.
                self.referenced[b as usize] = true;
                out.push(Node::new(Stmt::Goto(b), Vec::new()));
                continue;
            }
            if !as_body && !self.referenced[b as usize] && b != x && self.small_exit(b) {
                // Every jump here was replaced by a copy of the block.
                self.emitted[b as usize] = true;
                continue;
            }
            if self.emitted[b as usize] && self.exit_inline[b as usize] {
                // A way out of a loop that was written at the jump to it.
                continue;
            }
            let is_loop = self.is_header[b as usize] && !as_body;
            let ms: Vec<B> = if is_loop {
                // What follows the loop: the ways out it dominates, except those that
                // are written inside it; the one `break` goes to comes first.
                let follow = self.follow[b as usize];
                // A small one that is not the follow is repeated at every jump to it
                // and never stands behind the loop.
                let mut e: Vec<B> = self.exits[b as usize]
                    .iter()
                    .copied()
                    .filter(|&c| !self.exit_inline[c as usize] && (Some(c) == follow || !self.small_exit(c)))
                    .collect();
                e.sort_by_key(|&c| (Some(c) != follow, self.order[c as usize]));
                e
            } else {
                self.merges(b, if as_body { b } else { cx.region })
            };
            let inner_next = ms.first().copied().or(nxt);
            for i in (0..ms.len()).rev() {
                let n2 = if i + 1 < ms.len() {
                    Some(ms[i + 1])
                } else {
                    nxt
                };
                todo.push((ms[i], n2, false));
            }
            if is_loop {
                out.push(Node::new(Stmt::Label(b), Vec::new()));
                // `break` goes to the loop's follow. When that is not what comes after
                // the loop in the text (it is a merge point further out, the end of a
                // switch arm, ...), the jump to it is spelled out behind the loop.
                let brk = self.follow[b as usize];
                let after_loop = |s: &mut Self, out: &mut Vec<Node>| {
                    if let Some(f) = brk {
                        if Some(f) == inner_next {
                            s.referenced[f as usize] = true;
                        } else {
                            let jump = s.branch(b, f, &Cx { next: inner_next, ..*cx });
                            out.extend(jump);
                        }
                    }
                };
                if let Some((latch, cond)) = self.latch_step(b, brk) {
                    // `continue` inside the body runs the latch statements, then the
                    // loop test: do { ... } while (step, cond);
                    self.emitted[latch as usize] = true;
                    let bcx = Cx {
                        next: Some(latch),
                        brk,
                        cont: Some(latch),
                        region: b,
                    };
                    let mut body_nodes = self.tree(b, &bcx, true);
                    let steps = self.blocks[latch as usize].stmts.clone();
                    let addrs = self.blocks[latch as usize].term_addrs.clone();
                    let mut targets = Vec::new();
                    crate::cleanup::goto_targets(&body_nodes, &mut targets);
                    if targets.contains(&latch) {
                        // Something still jumps to the latch by name (it could not be a
                        // `continue`): spell the loop out with the latch as a label.
                        continue_to_goto(&mut body_nodes, latch);
                        body_nodes.push(Node::new(Stmt::Label(latch), Vec::new()));
                        body_nodes.extend(steps);
                        if let Some(c) = cond {
                            body_nodes.push(Node::new(
                                Stmt::If(
                                    c.negate(),
                                    vec![Node::new(Stmt::Break, Vec::new())],
                                    Vec::new(),
                                ),
                                addrs,
                            ));
                        }
                        out.push(Node::new(Stmt::Loop(body_nodes), Vec::new()));
                    } else {
                        out.push(Node::new(Stmt::DoStep(body_nodes, steps, cond), addrs));
                    }
                    after_loop(self, &mut out);
                    continue;
                }
                let bcx = Cx {
                    next: Some(b),
                    brk,
                    cont: Some(b),
                    region: b,
                };
                let body_nodes = self.tree(b, &bcx, true);
                out.push(Node::new(Stmt::Loop(body_nodes), Vec::new()));
                after_loop(self, &mut out);
                continue;
            }
            self.emitted[b as usize] = true;
            if !as_body {
                out.push(Node::new(Stmt::Label(b), Vec::new()));
            }
            out.extend(self.blocks[b as usize].stmts.iter().cloned());
            let icx = Cx {
                next: inner_next,
                ..*cx
            };
            let icx = if as_body {
                Cx {
                    next: inner_next,
                    brk: cx.brk,
                    cont: cx.cont,
                    region: b,
                }
            } else {
                icx
            };
            if let Some(t) = self.own(b, &icx, &mut out) {
                // Continues right here: the block is reached by falling into it.
                self.referenced[t as usize] = true;
                todo.push((t, inner_next, false));
            }
        }
        self.depth -= 1;
        out
    }

    /// Emit the terminator of `b`. Returns a block to continue with at the same level.
    fn own(&mut self, b: B, cx: &Cx, out: &mut Vec<Node>) -> Option<B> {
        let blk = &self.blocks[b as usize];
        let taddrs = blk.term_addrs.clone();
        match &blk.term {
            LTerm::Jump(t) => {
                let t = *t;
                if self.edge(b, t, cx) == Edge::Inline {
                    return Some(t);
                }
                let v = self.branch(b, t, cx);
                out.extend(v);
                None
            }
            LTerm::Cond(c, t, f) => {
                let (c, t, f) = (c.clone(), *t, *f);
                let (kt, kf) = (self.edge(b, t, cx), self.edge(b, f, cx));
                match (kt == Edge::Inline, kf == Edge::Inline) {
                    (true, true) => {
                        // Smaller subtree first: if it never rejoins, the other side
                        // continues at this level instead of nesting.
                        let t_first = self.subtree[t as usize] <= self.subtree[f as usize];
                        let (first, second) = if t_first { (t, f) } else { (f, t) };
                        let cond = if t_first { c } else { c.negate() };
                        let a = self.tree(first, cx, false);
                        if seq_diverges(&a) {
                            out.push(Node::new(Stmt::If(cond, a, Vec::new()), taddrs));
                            return Some(second);
                        }
                        let bnodes = self.tree(second, cx, false);
                        out.push(Node::new(Stmt::If(cond, a, bnodes), taddrs));
                        None
                    }
                    (true, false) | (false, true) => {
                        let (inl, other, cond_other) = if kt == Edge::Inline {
                            (t, f, c.negate())
                        } else {
                            (f, t, c)
                        };
                        let o = self.branch(b, other, cx);
                        if o.is_empty() {
                            // The other side falls through: if (cond to inline) { ... }
                            let a = self.tree(inl, cx, false);
                            out.push(Node::new(
                                Stmt::If(cond_other.negate(), a, Vec::new()),
                                taddrs,
                            ));
                            None
                        } else {
                            out.push(Node::new(Stmt::If(cond_other, o, Vec::new()), taddrs));
                            Some(inl)
                        }
                    }
                    (false, false) => {
                        let a = self.branch(b, t, cx);
                        let e = self.branch(b, f, cx);
                        if a.is_empty() && e.is_empty() {
                            if c.has_call() {
                                out.push(Node::new(Stmt::Eval(c), taddrs));
                            }
                        } else {
                            out.push(Node::new(Stmt::If(c, a, e), taddrs));
                        }
                        None
                    }
                }
            }
            LTerm::Switch(idx, cases, default) => {
                let idx = idx.clone();
                let mut groups: Vec<(B, Vec<u64>, bool)> = Vec::new();
                for (v, t) in cases {
                    match groups.iter_mut().find(|g| g.0 == *t) {
                        Some(g) => g.1.push(*v),
                        None => groups.push((*t, vec![*v], false)),
                    }
                }
                if let Some(d) = default {
                    match groups.iter_mut().find(|g| g.0 == *d) {
                        Some(g) => g.2 = true,
                        None => groups.push((*d, Vec::new(), true)),
                    }
                }
                let acx = Cx {
                    next: None,
                    brk: cx.next,
                    cont: cx.cont,
                    region: cx.region,
                };
                let mut arms = Vec::with_capacity(groups.len());
                for (t, vals, dfl) in groups {
                    let mut body = if Some(t) == cx.next {
                        self.referenced[t as usize] = true;
                        vec![Node::new(Stmt::Break, Vec::new())]
                    } else {
                        self.branch(b, t, &acx)
                    };
                    if !seq_diverges(&body) {
                        // Cannot happen (no fall-through target inside an arm), but a
                        // missing break would silently change meaning.
                        body.push(Node::new(Stmt::Break, Vec::new()));
                    }
                    arms.push(Arm {
                        cases: vals,
                        default: dfl,
                        body,
                    });
                }
                out.push(Node::new(Stmt::Switch(idx, arms), taddrs));
                None
            }
            LTerm::Ret(_) | LTerm::IndJump(_) | LTerm::Trap => {
                if let Some(n) = self.term_node(b) {
                    out.push(n);
                }
                None
            }
        }
    }
}

/// Rewrite the `continue`s that belong to this loop level into jumps to `label`.
fn continue_to_goto(nodes: &mut [Node], label: B) {
    for n in nodes.iter_mut() {
        match &mut n.s {
            Stmt::Continue => n.s = Stmt::Goto(label),
            Stmt::If(_, a, b) => {
                continue_to_goto(a, label);
                continue_to_goto(b, label);
            }
            Stmt::Switch(_, arms) => {
                for a in arms.iter_mut() {
                    continue_to_goto(&mut a.body, label);
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn structure(
    mut blocks: Vec<LBlock>,
    switches: &HashMap<u64, SwitchInfo>,
) -> Structured {
    if blocks.is_empty() {
        return Structured {
            body: Vec::new(),
            depth_limited: false,
        };
    }
    let mut entry = simplify_cfg(&mut blocks, switches);
    for _ in 0..4 {
        if !split_bridges(&mut blocks, entry) {
            break;
        }
        entry = simplify_cfg(&mut blocks, switches);
    }
    let n = blocks.len();
    let succs: Vec<Vec<B>> = blocks.iter().map(|b| b.succs()).collect();
    let (rpo, idom) = graph_dom(&succs, entry);
    let mut order = vec![u32::MAX; n];
    for (i, &b) in rpo.iter().enumerate() {
        order[b as usize] = i as u32;
    }
    let mut children: Vec<Vec<B>> = vec![Vec::new(); n];
    for &b in &rpo {
        if b != entry {
            children[idom[b as usize] as usize].push(b);
        }
    }
    // Dominator-tree intervals and subtree sizes.
    let mut din = vec![0u32; n];
    let mut dout = vec![0u32; n];
    let mut subtree = vec![1u32; n];
    {
        let mut t = 0u32;
        let mut st: Vec<(B, usize)> = vec![(entry, 0)];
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
                if let Some(&(p, _)) = st.last() {
                    subtree[p as usize] += subtree[b as usize];
                }
            }
        }
    }
    let dom =
        |a: B, b: B| din[a as usize] <= din[b as usize] && dout[b as usize] <= dout[a as usize];
    let mut preds: Vec<Vec<B>> = vec![Vec::new(); n];
    for &b in &rpo {
        for &s in &succs[b as usize] {
            preds[s as usize].push(b);
        }
    }
    // Natural loops.
    let mut is_header = vec![false; n];
    let mut latches: HashMap<B, Vec<B>> = HashMap::new();
    let mut fwd_preds = vec![0u32; n];
    for &b in &rpo {
        for &s in &succs[b as usize] {
            if dom(s, b) {
                is_header[s as usize] = true;
                latches.entry(s).or_default().push(b);
            } else {
                fwd_preds[s as usize] += 1;
            }
        }
    }
    let mut headers: Vec<B> = rpo
        .iter()
        .copied()
        .filter(|&b| is_header[b as usize])
        .collect();
    // Keep the loop-membership tables bounded on pathological inputs.
    if headers.len() as u64 * n as u64 > 40_000_000 {
        for &h in &headers {
            is_header[h as usize] = false;
        }
        // Back edges then count as ordinary (goto) edges.
        for &b in &rpo {
            for &s in &succs[b as usize] {
                if dom(s, b) {
                    fwd_preds[s as usize] += 1;
                }
            }
        }
        headers.clear();
    }
    let mut bodies: Vec<(B, Vec<bool>, u32)> = Vec::with_capacity(headers.len());
    for &h in &headers {
        let mut inb = vec![false; n];
        inb[h as usize] = true;
        let mut size = 1u32;
        let mut st: Vec<B> = Vec::new();
        for &l in latches.get(&h).map(|v| v.as_slice()).unwrap_or(&[]) {
            if !inb[l as usize] {
                inb[l as usize] = true;
                size += 1;
                st.push(l);
            }
        }
        while let Some(b) = st.pop() {
            for &p in &preds[b as usize] {
                // Only nodes the header dominates belong to the natural loop.
                if !inb[p as usize] && dom(h, p) {
                    inb[p as usize] = true;
                    size += 1;
                    st.push(p);
                }
            }
        }
        bodies.push((h, inb, size));
    }
    bodies.sort_by_key(|x| std::cmp::Reverse(x.2));
    let mut loop_of = vec![NOB; n];
    for (h, inb, _) in &bodies {
        for &b in &rpo {
            if inb[b as usize] {
                loop_of[b as usize] = *h;
            }
        }
    }
    let mut loop_parent = vec![NOB; n];
    for (i, (h, _, _)) in bodies.iter().enumerate() {
        // The smallest strictly enclosing loop: the closest earlier (larger) body
        // containing this header.
        for j in (0..i).rev() {
            if bodies[j].1[*h as usize] && bodies[j].0 != *h {
                loop_parent[*h as usize] = bodies[j].0;
                break;
            }
        }
    }
    // Exit targets of each loop, attached to the loop statement they leave.
    let mut exits: Vec<Vec<B>> = vec![Vec::new(); n];
    let region_of = |b: B| -> B {
        if is_header[b as usize] {
            loop_parent[b as usize]
        } else {
            loop_of[b as usize]
        }
    };
    for &e in &rpo {
        if e == entry {
            continue;
        }
        let d = idom[e as usize];
        let rd = loop_of[d as usize];
        let re = region_of(e);
        if rd == re {
            continue;
        }
        // Walk outwards from the dominator's loop to the loop whose parent is e's region.
        let mut l = rd;
        let mut guard = 0;
        while l != NOB && loop_parent[l as usize] != re && guard < n {
            l = loop_parent[l as usize];
            guard += 1;
        }
        if l != NOB && loop_parent[l as usize] == re {
            exits[l as usize].push(e);
        }
    }
    let mut s = S {
        blocks: &blocks,
        succs,
        idom,
        order,
        children,
        subtree,
        din,
        dout,
        is_header,
        loop_of,
        loop_parent,
        fwd_preds,
        exits,
        follow: vec![None; n],
        closed: vec![true; n],
        exit_inline: vec![false; n],
        emitted: vec![false; n],
        referenced: vec![false; n],
        depth: 0,
        depth_limited: false,
        pending: Vec::new(),
    };
    // A block is closed when no edge from what it dominates leads out of that: every
    // edge x -> y opens the dominators of x that do not dominate y.
    for &x in &rpo {
        for &y in &s.succs[x as usize].clone() {
            let mut a = x;
            for _ in 0..n {
                if s.dominates(a, y) {
                    break;
                }
                s.closed[a as usize] = false;
                let up = s.idom[a as usize];
                if up == NOB || up == a {
                    break;
                }
                a = up;
            }
        }
    }
    s.choose_follows(&rpo, &bodies);
    let top = Cx {
        next: None,
        brk: None,
        cont: None,
        region: NOB,
    };
    let mut body = s.tree(entry, &top, false);
    // Whatever was deferred or missed is emitted as labelled sections.
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 4 * n + 16 {
            break;
        }
        let nb = match s.pending.pop() {
            Some(b) => Some(b),
            None => rpo.iter().copied().find(|&b| {
                !s.emitted[b as usize] && (s.referenced[b as usize] || !s.small_exit(b))
            }),
        };
        let Some(b) = nb else { break };
        if s.emitted[b as usize] {
            continue;
        }
        s.referenced[b as usize] = true;
        let cx = Cx {
            next: None,
            brk: None,
            cont: None,
            region: if s.is_header[b as usize] {
                s.loop_parent[b as usize]
            } else {
                s.loop_of[b as usize]
            },
        };
        let part = s.tree(b, &cx, false);
        body.extend(part);
    }
    let depth_limited = s.depth_limited;
    Structured {
        body,
        depth_limited,
    }
}
