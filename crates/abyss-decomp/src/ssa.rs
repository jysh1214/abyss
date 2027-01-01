//! Dominators and SSA construction (pruned, Cytron-style) over `Get`/`Set` locations.
//! Re-runnable: the second round promotes stack slots once their accesses are known.

use crate::ir::*;
use crate::lift::{HINT_AFTER, HINT_BLOCK, HINT_ENTRY};

pub const NOB: B = u32::MAX;

/// Reverse post-order and immediate dominators (Cooper/Harvey/Kennedy) of a graph
/// given by successor lists. Nodes unreachable from `entry` get `idom == NOB` and are
/// absent from the returned order.
pub(crate) fn graph_dom(succs: &[Vec<B>], entry: B) -> (Vec<B>, Vec<B>) {
    let n = succs.len();
    let mut rpo: Vec<B> = Vec::with_capacity(n);
    let mut state = vec![0u8; n];
    if (entry as usize) < n {
        let mut stack: Vec<(B, usize)> = vec![(entry, 0)];
        state[entry as usize] = 1;
        while let Some(&mut (b, ref mut i)) = stack.last_mut() {
            if *i < succs[b as usize].len() {
                let s = succs[b as usize][*i];
                *i += 1;
                if (s as usize) < n && state[s as usize] == 0 {
                    state[s as usize] = 1;
                    stack.push((s, 0));
                }
            } else {
                rpo.push(b);
                stack.pop();
            }
        }
    }
    rpo.reverse();
    let mut order = vec![u32::MAX; n];
    for (i, &b) in rpo.iter().enumerate() {
        order[b as usize] = i as u32;
    }
    let mut preds: Vec<Vec<B>> = vec![Vec::new(); n];
    for &b in &rpo {
        for &s in &succs[b as usize] {
            if (s as usize) < n {
                preds[s as usize].push(b);
            }
        }
    }
    let mut idom = vec![NOB; n];
    if (entry as usize) < n {
        idom[entry as usize] = entry;
    }
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < n + 8 {
        changed = false;
        rounds += 1;
        for &b in rpo.iter().skip(1) {
            let mut new = NOB;
            for &p in &preds[b as usize] {
                if idom[p as usize] == NOB {
                    continue;
                }
                if new == NOB {
                    new = p;
                } else {
                    let (mut x, mut y) = (p, new);
                    let mut guard = 0;
                    while x != y && guard < 2 * n + 4 {
                        guard += 1;
                        while order[x as usize] > order[y as usize] {
                            x = idom[x as usize];
                        }
                        while order[y as usize] > order[x as usize] {
                            y = idom[y as usize];
                        }
                    }
                    new = x;
                }
            }
            if new != NOB && idom[b as usize] != new {
                idom[b as usize] = new;
                changed = true;
            }
        }
    }
    (rpo, idom)
}

/// Dominators of the IR function. Blocks unreachable from block 0 are emptied.
pub(crate) fn compute_dom(f: &mut Func) {
    let succs: Vec<Vec<B>> = f.blocks.iter().map(|b| b.succs()).collect();
    let (rpo, idom) = graph_dom(&succs, 0);
    for (bi, b) in f.blocks.iter_mut().enumerate() {
        if idom[bi] == NOB {
            b.insts.clear();
            b.term = Term::Trap;
        }
    }
    f.recompute_preds();
    f.rpo = rpo;
    f.idom = idom;
}

/// Dominator-tree children, in RPO order.
pub(crate) fn dom_children(f: &Func) -> Vec<Vec<B>> {
    let mut ch = vec![Vec::new(); f.blocks.len()];
    for &b in &f.rpo {
        if b != 0 {
            let d = f.idom[b as usize];
            if d != NOB {
                ch[d as usize].push(b);
            }
        }
    }
    ch
}

fn dom_frontiers(f: &Func) -> Vec<Vec<B>> {
    let n = f.blocks.len();
    let mut df: Vec<Vec<B>> = vec![Vec::new(); n];
    for &b in &f.rpo {
        let preds = &f.blocks[b as usize].preds;
        if preds.len() < 2 {
            continue;
        }
        let id = f.idom[b as usize];
        for &p in preds {
            if f.idom[p as usize] == NOB {
                continue;
            }
            let mut r = p;
            let mut guard = 0;
            while r != id && guard <= n {
                guard += 1;
                if df[r as usize].last() != Some(&b) && !df[r as usize].contains(&b) {
                    df[r as usize].push(b);
                }
                if r == f.idom[r as usize] {
                    break;
                }
                r = f.idom[r as usize];
            }
        }
    }
    df
}

/// Replace all `Get`/`Set` pseudo-instructions by SSA values. Requires `compute_dom`.
pub(crate) fn construct(f: &mut Func, func_start: u64) {
    let n = f.blocks.len();
    let nlocs = f.nlocs();
    let nw = nlocs.div_ceil(64);
    // Per-block upward-exposed uses and definitions.
    let mut gen = vec![0u64; n * nw];
    let mut kill = vec![0u64; n * nw];
    let mut def_blocks: Vec<Vec<B>> = vec![Vec::new(); nlocs];
    let mut any = false;
    for &b in &f.rpo {
        let base = b as usize * nw;
        for &v in &f.blocks[b as usize].insts {
            match f.insts[v as usize].op {
                Op::Get(l) => {
                    any = true;
                    let (w, m) = (l as usize / 64, 1u64 << (l % 64));
                    if kill[base + w] & m == 0 {
                        gen[base + w] |= m;
                    }
                }
                Op::Set(l) => {
                    any = true;
                    let (w, m) = (l as usize / 64, 1u64 << (l % 64));
                    kill[base + w] |= m;
                    if def_blocks[l as usize].last() != Some(&b) {
                        def_blocks[l as usize].push(b);
                    }
                }
                _ => {}
            }
        }
    }
    if !any {
        return;
    }
    // Liveness of locations (backward, worklist).
    let mut live_in = gen.clone();
    let mut live_out = vec![0u64; n * nw];
    let succs: Vec<Vec<B>> = f.blocks.iter().map(|b| b.succs()).collect();
    let mut on_list = vec![true; n];
    let mut work: Vec<B> = f.rpo.clone();
    let mut budget = (n as u64 + 16) * (nlocs as u64 + 16) * 4;
    while let Some(b) = work.pop() {
        on_list[b as usize] = false;
        if budget == 0 {
            break;
        }
        budget -= 1;
        let base = b as usize * nw;
        let mut changed = false;
        for w in 0..nw {
            let mut o = 0u64;
            for &s in &succs[b as usize] {
                o |= live_in[s as usize * nw + w];
            }
            live_out[base + w] = o;
            let i = gen[base + w] | (o & !kill[base + w]);
            if i != live_in[base + w] {
                live_in[base + w] = i;
                changed = true;
            }
        }
        if changed {
            for &p in &f.blocks[b as usize].preds {
                if !on_list[p as usize] {
                    on_list[p as usize] = true;
                    work.push(p);
                }
            }
        }
    }
    // Phi placement on iterated dominance frontiers, pruned by liveness.
    let df = dom_frontiers(f);
    let mut phis_at: Vec<Vec<(u32, V)>> = vec![Vec::new(); n];
    let mut stamp = vec![u32::MAX; n];
    let mut queued = vec![u32::MAX; n];
    for l in 0..nlocs as u32 {
        if def_blocks[l as usize].is_empty() {
            continue;
        }
        let (w, m) = (l as usize / 64, 1u64 << (l % 64));
        let mut wl: Vec<B> = def_blocks[l as usize].clone();
        for &b in &wl {
            queued[b as usize] = l;
        }
        while let Some(b) = wl.pop() {
            for &d in &df[b as usize] {
                if stamp[d as usize] == l {
                    continue;
                }
                stamp[d as usize] = l;
                if live_in[d as usize * nw + w] & m == 0 {
                    continue;
                }
                let ty = f.loc_ty(l);
                let np = f.blocks[d as usize].preds.len();
                let addr = f.blocks[d as usize].start;
                let phi = f.add_vec(Op::Phi, ty, vec![NOV; np], addr);
                phis_at[d as usize].push((l, phi));
                if queued[d as usize] != l {
                    queued[d as usize] = l;
                    wl.push(d);
                }
            }
        }
    }
    // Renaming along the dominator tree.
    let children = dom_children(f);
    let mut stacks: Vec<Vec<V>> = vec![Vec::new(); nlocs];
    let mut inits: Vec<V> = vec![NOV; nlocs];
    let mut new_inits: Vec<V> = Vec::new();
    // (block, child cursor, pushed locations)
    let mut walk: Vec<(B, usize, Vec<u32>)> = Vec::new();
    let mut hints: Vec<(V, u32, u64, u8)> = Vec::new();

    fn top(
        f: &mut Func,
        stacks: &[Vec<V>],
        inits: &mut [V],
        new_inits: &mut Vec<V>,
        hints: &mut Vec<(V, u32, u64, u8)>,
        l: u32,
        fs: u64,
    ) -> V {
        if let Some(&v) = stacks[l as usize].last() {
            return v;
        }
        if inits[l as usize] == NOV {
            let ty = f.loc_ty(l);
            let v = f.add(Op::Init(l), ty, &[], fs);
            inits[l as usize] = v;
            new_inits.push(v);
            hints.push((v, l, fs, HINT_ENTRY));
        }
        inits[l as usize]
    }

    let enter = |b: B,
                 f: &mut Func,
                 stacks: &mut Vec<Vec<V>>,
                 inits: &mut Vec<V>,
                 new_inits: &mut Vec<V>,
                 hints: &mut Vec<(V, u32, u64, u8)>|
     -> Vec<u32> {
        let mut pushed: Vec<u32> = Vec::new();
        let list = std::mem::take(&mut f.blocks[b as usize].insts);
        let mut out: Vec<V> = Vec::with_capacity(list.len() + phis_at[b as usize].len());
        let bstart = f.blocks[b as usize].start;
        for &(l, phi) in &phis_at[b as usize] {
            stacks[l as usize].push(phi);
            pushed.push(l);
            out.push(phi);
            hints.push((phi, l, bstart, HINT_BLOCK));
        }
        for v in list {
            let na = f.insts[v as usize].args.len();
            for k in 0..na {
                let a = f.insts[v as usize].args.as_slice()[k];
                if a != NOV {
                    let r = f.res(a);
                    f.insts[v as usize].args.as_mut_slice()[k] = r;
                }
            }
            match f.insts[v as usize].op {
                Op::Get(l) => {
                    let cur = top(f, stacks, inits, new_inits, hints, l, func_start);
                    f.replace(v, cur);
                }
                Op::Set(l) => {
                    let val = f.insts[v as usize].args.as_slice()[0];
                    stacks[l as usize].push(val);
                    pushed.push(l);
                    hints.push((val, l, f.insts[v as usize].addr, HINT_AFTER));
                    f.insts[v as usize].op = Op::Nop;
                }
                _ => out.push(v),
            }
        }
        f.blocks[b as usize].insts = out;
        for &s in &succs[b as usize] {
            if phis_at[s as usize].is_empty() {
                continue;
            }
            let j = match f.blocks[s as usize].preds.iter().position(|&p| p == b) {
                Some(j) => j,
                None => continue,
            };
            for &(l, phi) in &phis_at[s as usize] {
                let cur = top(f, stacks, inits, new_inits, hints, l, func_start);
                f.insts[phi as usize].args.as_mut_slice()[j] = cur;
            }
        }
        pushed
    };

    if n > 0 {
        let pushed = enter(0, f, &mut stacks, &mut inits, &mut new_inits, &mut hints);
        walk.push((0, 0, pushed));
    }
    while let Some(frame) = walk.last_mut() {
        let b = frame.0;
        if frame.1 < children[b as usize].len() {
            let c = children[b as usize][frame.1];
            frame.1 += 1;
            let pushed = enter(c, f, &mut stacks, &mut inits, &mut new_inits, &mut hints);
            walk.push((c, 0, pushed));
        } else {
            let (_, _, pushed) = walk.pop().unwrap_or((0, 0, Vec::new()));
            for l in pushed {
                stacks[l as usize].pop();
            }
        }
    }
    // Phi operands from predecessors that are unreachable never got filled in.
    for b in 0..n {
        for &(l, phi) in &phis_at[b] {
            let np = f.insts[phi as usize].args.len();
            for k in 0..np {
                if f.insts[phi as usize].args.as_slice()[k] == NOV {
                    let ty = f.loc_ty(l);
                    let u = f.add(Op::Undef, ty, &[], 0);
                    new_inits.push(u);
                    f.insts[phi as usize].args.as_mut_slice()[k] = u;
                }
            }
        }
    }
    if !new_inits.is_empty() && n > 0 {
        let mut l0 = new_inits;
        l0.extend(std::mem::take(&mut f.blocks[0].insts));
        f.blocks[0].insts = l0;
    }
    f.hints.extend(hints);
    f.compact();
}

/// Innermost natural-loop header of every block (`NOB` outside any loop). A header
/// belongs to its own loop.
pub(crate) fn innermost_loops(succs: &[Vec<B>], rpo: &[B], idom: &[B]) -> Vec<B> {
    let n = succs.len();
    let mut loop_of = vec![NOB; n];
    // Dominator-tree intervals.
    let mut children: Vec<Vec<B>> = vec![Vec::new(); n];
    for &b in rpo.iter().skip(1) {
        if idom[b as usize] != NOB {
            children[idom[b as usize] as usize].push(b);
        }
    }
    let mut din = vec![0u32; n];
    let mut dout = vec![0u32; n];
    if let Some(&e) = rpo.first() {
        let mut t = 0u32;
        let mut st: Vec<(B, usize)> = vec![(e, 0)];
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
    let dom =
        |a: B, b: B| din[a as usize] <= din[b as usize] && dout[b as usize] <= dout[a as usize];
    let mut preds: Vec<Vec<B>> = vec![Vec::new(); n];
    let mut latches: Vec<Vec<B>> = vec![Vec::new(); n];
    let mut nheaders = 0u64;
    for &b in rpo {
        for &s in &succs[b as usize] {
            preds[s as usize].push(b);
            if dom(s, b) {
                if latches[s as usize].is_empty() {
                    nheaders += 1;
                }
                latches[s as usize].push(b);
            }
        }
    }
    if nheaders * n as u64 > 20_000_000 {
        return loop_of;
    }
    // Outer headers come first in RPO, so inner loops overwrite their blocks.
    let mut mark = vec![NOB; n];
    for &h in rpo {
        if latches[h as usize].is_empty() {
            continue;
        }
        let mut st: Vec<B> = Vec::new();
        mark[h as usize] = h;
        loop_of[h as usize] = h;
        for &l in &latches[h as usize] {
            if mark[l as usize] != h {
                mark[l as usize] = h;
                st.push(l);
            }
        }
        while let Some(b) = st.pop() {
            loop_of[b as usize] = h;
            for &p in &preds[b as usize] {
                if mark[p as usize] != h && dom(h, p) {
                    mark[p as usize] = h;
                    st.push(p);
                }
            }
        }
    }
    loop_of
}
