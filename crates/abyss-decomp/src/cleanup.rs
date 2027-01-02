//! Post-passes over the structured statement tree: early-exit flattening, `while` /
//! `do`-`while` / `for` recovery, dead-code trimming and small peepholes.

use crate::ast::*;
use crate::ir::*;

fn has_load(e: &Expr) -> bool {
    e.op == Op::Load || e.args.iter().any(has_load)
}

fn is_label(n: &Node) -> bool {
    matches!(n.s, Stmt::Label(_))
}

fn single_break(v: &[Node]) -> bool {
    v.len() == 1 && matches!(v[0].s, Stmt::Break)
}

fn single_continue(v: &[Node]) -> bool {
    v.len() == 1 && matches!(v[0].s, Stmt::Continue)
}

/// `islessgreater(a, b) || isunordered(a, b)` is C's `a != b`, and the negation of
/// both joined by `&&` is `a == b`.
pub(crate) fn tidy_cond(e: Expr) -> Expr {
    let Expr { op, ty, args, src } = e;
    let mut args: Vec<Expr> = args.into_iter().map(tidy_cond).collect();
    if (op == Op::LOr || op == Op::LAnd) && args.len() == 2 {
        let strip = |x: &Expr, neg: bool| -> Option<(Op, Expr, Expr)> {
            let inner = if neg {
                if (x.op == Op::LNot || x.op == Op::Not) && x.args.len() == 1 {
                    &x.args[0]
                } else {
                    return None;
                }
            } else {
                x
            };
            if matches!(inner.op, Op::FOne | Op::FUno) && inner.args.len() == 2 {
                Some((inner.op, inner.args[0].clone(), inner.args[1].clone()))
            } else {
                None
            }
        };
        let neg = op == Op::LAnd;
        if let (Some((o1, a1, b1)), Some((o2, a2, b2))) =
            (strip(&args[0], neg), strip(&args[1], neg))
        {
            let same = (a1 == a2 && b1 == b2) || (a1 == b2 && b1 == a2);
            if o1 != o2 && same {
                let eq = Expr {
                    op: Op::FEq,
                    ty: Ty::I1,
                    args: vec![a1, b1],
                    src: NOV,
                };
                return if neg {
                    eq
                } else {
                    Expr::un(Op::LNot, Ty::I1, eq)
                };
            }
        }
    }
    if op == Op::LNot && args.len() == 1 && (args[0].op == Op::LNot) && args[0].args.len() == 1 {
        return args.remove(0).args.remove(0);
    }
    // !(a || b), !(a < b): push the negation inwards where that is exact.
    if (op == Op::LNot || (op == Op::Not && ty == Ty::I1)) && args.len() == 1 {
        let a = &args[0];
        let int_cmp = matches!(
            a.op,
            Op::Eq | Op::Ne | Op::Slt | Op::Sle | Op::Ult | Op::Ule
        ) && a.args.first().map(|x| x.ty.is_int()).unwrap_or(false);
        let logic = matches!(a.op, Op::LAnd | Op::LOr)
            || (matches!(a.op, Op::And | Op::Or) && a.ty == Ty::I1);
        if int_cmp || logic {
            return tidy_cond(args.remove(0).negate());
        }
    }
    Expr { op, ty, args, src }
}

fn clean_seq(nodes: Vec<Node>) -> Vec<Node> {
    let mut out: Vec<Node> = Vec::with_capacity(nodes.len());
    for n in nodes {
        let Node { s, addrs } = n;
        match s {
            Stmt::If(c, a, b) => {
                let c = tidy_cond(c);
                let mut a = clean_seq(a);
                let mut b = clean_seq(b);
                let mut c = c;
                if a.is_empty() && b.is_empty() {
                    if c.has_call() {
                        out.push(Node::new(Stmt::Eval(c.effects_only()), addrs));
                    }
                    continue;
                }
                if a.is_empty() {
                    std::mem::swap(&mut a, &mut b);
                    c = c.negate();
                }
                if b.is_empty() {
                    // if (x) { if (y) { ... } }  ->  if (x && y) { ... }
                    if a.len() == 1 {
                        if let Stmt::If(_, _, ref e2) = a[0].s {
                            if e2.is_empty() {
                                let inner = a.pop();
                                if let Some(Node {
                                    s: Stmt::If(c2, a2, _),
                                    addrs: ad2,
                                }) = inner
                                {
                                    let mut ad = addrs;
                                    ad.extend(ad2);
                                    ad.sort_unstable();
                                    ad.dedup();
                                    let cc = Expr {
                                        op: Op::LAnd,
                                        ty: Ty::I1,
                                        args: vec![c, c2],
                                        src: NOV,
                                    };
                                    out.push(Node::new(Stmt::If(cc, a2, Vec::new()), ad));
                                    continue;
                                }
                            }
                        }
                    }
                    out.push(Node::new(Stmt::If(c, a, b), addrs));
                    continue;
                }
                // Early exit: the arm that leaves goes first, the rest loses a level.
                if seq_diverges(&a) {
                    out.push(Node::new(Stmt::If(c, a, Vec::new()), addrs));
                    out.extend(b);
                } else if seq_diverges(&b) {
                    out.push(Node::new(Stmt::If(c.negate(), b, Vec::new()), addrs));
                    out.extend(a);
                } else {
                    out.push(Node::new(Stmt::If(c, a, b), addrs));
                }
            }
            Stmt::Loop(body) => {
                let mut body = clean_seq(body);
                while matches!(body.last().map(|n| &n.s), Some(Stmt::Continue)) {
                    body.pop();
                }
                let first = body.iter().position(|n| !is_label(n));
                // while (cond) { ... }
                if let Some(fi) = first {
                    if let Stmt::If(_, a, b) = &body[fi].s {
                        if single_break(a) && b.is_empty() && fi == 0 {
                            let Node { s, addrs: ad } = body.remove(0);
                            if let Stmt::If(c, _, _) = s {
                                out.push(Node::new(Stmt::While(c.negate(), body), ad));
                                continue;
                            }
                        }
                    }
                }
                // do { ... } while (cond);
                let n = body.len();
                if n >= 1 {
                    let dw = match &body[n - 1].s {
                        Stmt::If(_, a, b) if single_break(a) && b.is_empty() => Some(true),
                        Stmt::If(_, a, b) if single_continue(a) && single_break(b) => Some(false),
                        _ => None,
                    };
                    if let Some(neg) = dw {
                        if !has_continue(&body[..n - 1]) {
                            let Node { s, addrs: ad } = body
                                .pop()
                                .unwrap_or_else(|| Node::new(Stmt::Break, Vec::new()));
                            if let Stmt::If(c, _, _) = s {
                                let c = if neg { c.negate() } else { c };
                                out.push(Node::new(Stmt::DoWhile(body, c), ad));
                                continue;
                            }
                        }
                    }
                }
                if n >= 2 {
                    // ...; if (c) continue; break;
                    let tail_ok = matches!(body[n - 1].s, Stmt::Break)
                        && matches!(&body[n - 2].s, Stmt::If(_, a, b) if single_continue(a) && b.is_empty());
                    if tail_ok && !has_continue(&body[..n - 2]) {
                        body.pop();
                        let Node { s, addrs: ad } = body
                            .pop()
                            .unwrap_or_else(|| Node::new(Stmt::Break, Vec::new()));
                        if let Stmt::If(c, _, _) = s {
                            out.push(Node::new(Stmt::DoWhile(body, c), ad));
                            continue;
                        }
                    }
                }
                // A "loop" that always leaves after one pass.
                if n >= 1
                    && matches!(body[n - 1].s, Stmt::Break)
                    && !has_break(&body[..n - 1])
                    && !has_continue(&body[..n - 1])
                {
                    body.pop();
                    out.extend(body);
                    continue;
                }
                out.push(Node::new(Stmt::Loop(body), addrs));
            }
            Stmt::Switch(idx, arms) => {
                let arms = arms
                    .into_iter()
                    .map(|a| Arm {
                        cases: a.cases,
                        default: a.default,
                        body: clean_seq(a.body),
                    })
                    .collect();
                out.push(Node::new(Stmt::Switch(idx, arms), addrs));
            }
            Stmt::DoStep(body, steps, cond) => {
                let mut body = clean_seq(body);
                while matches!(body.last().map(|n| &n.s), Some(Stmt::Continue)) {
                    body.pop();
                }
                let cond = cond.map(tidy_cond);
                if !has_continue(&body) {
                    // Nothing jumps to the step: it is an ordinary loop tail.
                    body.extend(steps);
                    if let Some(c) = cond {
                        body.push(Node::new(
                            Stmt::If(
                                c.negate(),
                                vec![Node::new(Stmt::Break, Vec::new())],
                                Vec::new(),
                            ),
                            addrs,
                        ));
                    }
                    out.extend(clean_seq(vec![Node::new(Stmt::Loop(body), Vec::new())]));
                    continue;
                }
                // for (; cond; step) when the body starts with the exit test.
                if cond.is_none() && steps.len() == 1 {
                    let lead = matches!(body.first().map(|n| &n.s), Some(Stmt::If(_, a, b)) if single_break(a) && b.is_empty());
                    if lead {
                        let Node { s, addrs: ad } = body.remove(0);
                        if let Stmt::If(c, _, _) = s {
                            let mut steps = steps;
                            let step = steps.pop().map(Box::new);
                            let mut all = addrs;
                            all.extend(ad);
                            all.sort_unstable();
                            all.dedup();
                            out.push(Node::new(Stmt::For(None, c.negate(), step, body), all));
                            continue;
                        }
                    }
                }
                out.push(Node::new(Stmt::DoStep(body, steps, cond), addrs));
            }
            s => out.push(Node::new(s, addrs)),
        }
    }
    // Peepholes over neighbours.
    let mut res: Vec<Node> = Vec::with_capacity(out.len());
    let mut dead = false;
    for n in out {
        if is_label(&n) {
            dead = false;
        }
        if dead {
            continue;
        }
        // v = e; return v;  ->  return e;
        if let Stmt::Return(Some(e)) = &n.s {
            if let (Some(v), Some(prev)) = (e.as_var(), res.last()) {
                if matches!(&prev.s, Stmt::Assign(pv, _) if *pv == v) {
                    if let Some(Node {
                        s: Stmt::Assign(_, pe),
                        addrs: mut pa,
                    }) = res.pop()
                    {
                        pa.extend(n.addrs.iter().copied());
                        pa.sort_unstable();
                        pa.dedup();
                        res.push(Node::new(Stmt::Return(Some(pe)), pa));
                        dead = true;
                        continue;
                    }
                }
            }
        }
        // i = init; while (c) { ...; i = step }  ->  for (...)
        let loop_parts: Option<(u32, bool)> = match &n.s {
            Stmt::While(c, body) => match body.last().map(|x| &x.s) {
                Some(Stmt::Assign(v, e))
                    if e.mentions(*v)
                        && c.mentions(*v)
                        && !has_continue(&body[..body.len() - 1]) =>
                {
                    Some((*v, false))
                }
                _ => None,
            },
            Stmt::For(None, c, Some(step), _) => match &step.s {
                Stmt::Assign(v, _) if c.mentions(*v) => Some((*v, true)),
                _ => None,
            },
            _ => None,
        };
        if let Some((v, is_for)) = loop_parts {
            // The initialisation may sit behind a few unrelated plain assignments
            // (`i = 0; s = 0; while ...`): it commutes with them.
            let mut at: Option<usize> = None;
            for back in 1..=3usize {
                if back > res.len() {
                    break;
                }
                let k = res.len() - back;
                match &res[k].s {
                    Stmt::Assign(pv, pe) if *pv == v => {
                        let later = &res[k + 1..];
                        let mut indep = !pe.has_call() && !has_load(pe);
                        for o in later {
                            if let Stmt::Assign(ov, oe) = &o.s {
                                if oe.mentions(v) || pe.mentions(*ov) {
                                    indep = false;
                                }
                            }
                        }
                        if indep {
                            at = Some(k);
                        }
                        break;
                    }
                    Stmt::Assign(_, oe) if !oe.has_call() && !has_load(oe) => continue,
                    _ => break,
                }
            }
            if let Some(k) = at {
                let init = Some(res.remove(k));
                match n {
                    Node {
                        s: Stmt::While(c, mut body),
                        addrs,
                    } if !is_for => {
                        let step = body.pop();
                        res.push(Node::new(
                            Stmt::For(init.map(Box::new), c, step.map(Box::new), body),
                            addrs,
                        ));
                    }
                    Node {
                        s: Stmt::For(_, c, step, body),
                        addrs,
                    } => {
                        res.push(Node::new(
                            Stmt::For(init.map(Box::new), c, step, body),
                            addrs,
                        ));
                    }
                    other => res.push(other),
                }
                continue;
            }
        }
        // goto L; L:
        if let (Stmt::Label(l), Some(prev)) = (&n.s, res.last()) {
            if matches!(prev.s, Stmt::Goto(g) if g == *l) {
                res.pop();
            }
        }
        dead = n.diverges();
        res.push(n);
    }
    res
}

/// Count gotos and collect their targets.
pub(crate) fn goto_targets(nodes: &[Node], out: &mut Vec<u32>) {
    for n in nodes {
        match &n.s {
            Stmt::Goto(l) => out.push(*l),
            Stmt::If(_, a, b) => {
                goto_targets(a, out);
                goto_targets(b, out);
            }
            Stmt::Loop(b)
            | Stmt::While(_, b)
            | Stmt::DoWhile(b, _)
            | Stmt::For(_, _, _, b)
            | Stmt::DoStep(b, _, _) => goto_targets(b, out),
            Stmt::Switch(_, arms) => {
                for a in arms {
                    goto_targets(&a.body, out);
                }
            }
            _ => {}
        }
    }
}

fn strip_labels(nodes: Vec<Node>, keep: &[u32]) -> Vec<Node> {
    let mut out = Vec::with_capacity(nodes.len());
    for n in nodes {
        let Node { s, addrs } = n;
        let s = match s {
            Stmt::Label(l) => {
                if keep.contains(&l) {
                    Stmt::Label(l)
                } else {
                    continue;
                }
            }
            Stmt::If(c, a, b) => Stmt::If(c, strip_labels(a, keep), strip_labels(b, keep)),
            Stmt::Loop(b) => Stmt::Loop(strip_labels(b, keep)),
            Stmt::While(c, b) => Stmt::While(c, strip_labels(b, keep)),
            Stmt::DoWhile(b, c) => Stmt::DoWhile(strip_labels(b, keep), c),
            Stmt::For(i, c, st, b) => Stmt::For(i, c, st, strip_labels(b, keep)),
            Stmt::DoStep(b, st, c) => Stmt::DoStep(strip_labels(b, keep), st, c),
            Stmt::Switch(i, arms) => Stmt::Switch(
                i,
                arms.into_iter()
                    .map(|a| Arm {
                        cases: a.cases,
                        default: a.default,
                        body: strip_labels(a.body, keep),
                    })
                    .collect(),
            ),
            s => s,
        };
        out.push(Node::new(s, addrs));
    }
    out
}

pub(crate) fn cleanup(body: Vec<Node>, returns_void: bool) -> Vec<Node> {
    // Labels nobody jumps to only get in the way of the pattern matching below.
    let mut targets = Vec::new();
    goto_targets(&body, &mut targets);
    targets.sort_unstable();
    targets.dedup();
    let body = strip_labels(body, &targets);
    let mut b = clean_seq(body);
    if returns_void {
        // A final bare `return;` says nothing.
        while matches!(b.last().map(|n| &n.s), Some(Stmt::Return(None))) {
            b.pop();
        }
    }
    b
}
