//! Defects that show in how one expression is written, whatever its variables hold: a
//! comparison that can only go one way, a `scanf` that reads as much as there is, a
//! `realloc` whose failure loses the memory.

use crate::flow::{always_in, each_stmt, has_continue, keeps_size, leaves_early, operator_assigns, scan_expr, scan_stmt, strip_pointer_casts, Mention};
use crate::tree::{DeclId, DeclKind, Expr, Function, Pos, Stmt, Type};
use crate::{Finding, Note};

pub fn run(f: &Function) -> Vec<Finding> {
    let mut out = Vec::new();
    scan_stmt(&f.body, &mut |e, _| {
        compare_with_zero(f, e, &mut out);
        scanf_width(f, e, &mut out);
        realloc_lost(f, e, &mut out);
        same_operands(f, e, &mut out);
    });
    each_stmt(&f.body, &mut |s| {
        size_as_index(f, s, &mut out);
        same_branches(f, s, &mut out);
        changed_in_its_loop(f, s, &mut out);
    });
    erased_and_used(f, &mut out);
    members_without_value(f, &mut out);
    out
}

fn finding(f: &Function, rule: &str, severity: &str, e: &Expr, message: String) -> Finding {
    Finding {
        rule: rule.to_string(),
        severity: severity.to_string(),
        file: f.file.clone(),
        line: e.pos().line,
        col: e.pos().col,
        function: f.name.clone(),
        message,
        notes: Vec::new(),
    }
}

/// The expression under the conversions the compiler adds around an operand.
fn operand(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { kind, explicit: false, e, .. } if matches!(kind.as_str(), "LValueToRValue" | "NoOp" | "IntegralCast") => operand(e),
        other => other,
    }
}

fn name(f: &Function, e: &Expr) -> Option<String> {
    f.show(e)
}

/// `u < 0` and `u >= 0` where `u` is unsigned: never true, always true.
fn compare_with_zero(f: &Function, e: &Expr, out: &mut Vec<Finding>) {
    let Expr::Binary { op, l, r, pos, .. } = e else { return };
    // What a template does with one type it may not do with another; what a macro
    // compares it compares for every type it is used with.
    if f.template || pos.in_macro {
        return;
    }
    let zero = |e: &Expr| matches!(operand(e), Expr::Int { value: 0, .. });
    let (value, verdict) = match op.as_str() {
        "<" if zero(r) => (l, "never true"),
        ">=" if zero(r) => (l, "always true"),
        ">" if zero(l) => (r, "never true"),
        "<=" if zero(l) => (r, "always true"),
        _ => return,
    };
    // Compared as unsigned, and unsigned as it was declared: not an enumeration, which
    // is tested this way to see that it is in range, and not a constant.
    let unsigned = |e: &Expr| matches!(f.value_ty(e.ty()), Type::Int { signed: false, .. });
    let inner = operand(value);
    if !unsigned(value) || !unsigned(inner) || inner.pos().in_macro || matches!(inner, Expr::Int { .. } | Expr::SizeOf { .. }) {
        return;
    }
    let Some(shown) = name(f, value) else { return };
    let written = if zero(r) { format!("{shown} {op} 0") } else { format!("0 {op} {shown}") };
    out.push(finding(f, "abyss.unsigned-compare", "note", e, format!("'{written}' is {verdict}: '{shown}' is unsigned")));
}

/// `scanf("%s", buf)`: nothing limits what is read to what the buffer holds.
fn scanf_width(f: &Function, e: &Expr, out: &mut Vec<Finding>) {
    let Expr::Call { name: Some(called), args, .. } = e else { return };
    let called = called.strip_prefix("__isoc99_").unwrap_or(called);
    let format = match called {
        "scanf" | "vscanf" => 0,
        "fscanf" | "sscanf" | "vfscanf" | "vsscanf" => 1,
        _ => return,
    };
    let Some(Expr::Cast { e: literal, .. }) = args.get(format).map(strip_pointer_casts) else { return };
    let Expr::Str { text: Some(text), .. } = &**literal else { return };
    let mut rest = text.as_str();
    while let Some(at) = rest.find('%') {
        rest = &rest[at + 1..];
        if let Some(after) = rest.strip_prefix('%') {
            rest = after;
            continue;
        }
        // %[*][width][m][length]conversion
        let skipped = rest.starts_with('*');
        let spec = rest.trim_start_matches('*');
        let width = spec.bytes().take_while(u8::is_ascii_digit).count();
        let spec = &spec[width..];
        let allocates = spec.starts_with('m');
        let spec = spec.trim_start_matches(['m', 'h', 'l', 'L', 'j', 'z', 't', 'q']);
        if let Some(conversion) = spec.chars().next().filter(|c| matches!(c, 's' | '[')) {
            if width == 0 && !skipped && !allocates {
                let shown = if conversion == 's' { "%s" } else { "%[" };
                out.push(finding(
                    f,
                    "abyss.scanf-width",
                    "warning",
                    e,
                    format!("{called} reads {shown} without a width: input longer than the buffer is written past its end"),
                ));
                return;
            }
        }
    }
}

/// `p = realloc(p, n)`: when it fails, `p` is null and what it pointed to is lost.
fn realloc_lost(f: &Function, e: &Expr, out: &mut Vec<Finding>) {
    let Expr::Binary { op, l, r, .. } = e else { return };
    if op != "=" {
        return;
    }
    let Expr::Call { name: Some(called), args, .. } = strip_pointer_casts(r) else { return };
    if called != "realloc" && called != "__builtin_realloc" {
        return;
    }
    let Some(old) = args.first() else { return };
    if !same_place(l, old) {
        return;
    }
    // The block is lost only if this was the one pointer to it. A parameter is the
    // caller's copy of one it still has; a local may be a copy of another variable.
    if let Expr::Ref { decl, .. } = &**l {
        match f.decls.get(*decl).map(|d| d.kind) {
            Some(DeclKind::Param) => return,
            Some(DeclKind::Local) if !owns(f, *decl) => return,
            _ => {}
        }
    }
    let shown = name(f, l).map(|n| format!("'{n}'")).unwrap_or_else(|| "the pointer".into());
    out.push(finding(
        f,
        "abyss.realloc-lost",
        "warning",
        e,
        format!("realloc returns null when it fails and leaves the block as it is: {shown} is then overwritten with null, and the block is lost"),
    ));
}

/// True when two expressions name the same place.
fn same_place(a: &Expr, b: &Expr) -> bool {
    match (a.bare(), b.bare()) {
        (Expr::Ref { decl: x, .. }, Expr::Ref { decl: y, .. }) => x == y,
        (Expr::Member { base: x, field: p, arrow: s, .. }, Expr::Member { base: y, field: q, arrow: t, .. }) => p == q && s == t && same_place(x, y),
        (Expr::Unary { op: p, e: x, .. }, Expr::Unary { op: q, e: y, .. }) => p == "*" && q == "*" && same_place(x, y),
        (Expr::Index { base: x, index: i, .. }, Expr::Index { base: y, index: j, .. }) => {
            same_place(x, y)
                && match (operand(i), operand(j)) {
                    (Expr::Int { value: p, .. }, Expr::Int { value: q, .. }) => p == q,
                    (p, q) => same_place(p, q),
                }
        }
        (Expr::Cast { kind: p, e: x, .. }, Expr::Cast { kind: q, e: y, .. }) => p == q && same_place(x, y),
        _ => false,
    }
}

/// True when a local pointer is the one holder of what it points to: all it is ever
/// given is what a function returned, or null; it is not moved; and its value is not
/// kept in another variable, which would still have the block.
fn owns(f: &Function, var: DeclId) -> bool {
    fn fresh(e: &Expr) -> bool {
        match e {
            Expr::Cast { e, .. } => fresh(e),
            Expr::Call { .. } | Expr::Null { .. } | Expr::Int { .. } | Expr::New { .. } => true,
            _ => false,
        }
    }
    let is_var = |e: &Expr| matches!(e, Expr::Ref { decl, .. } if *decl == var);
    let copies = |e: &Expr| is_var(e.bare());
    let mut owns = true;
    each_stmt(&f.body, &mut |s| {
        if let Stmt::Decl { decl, init: Some(init), .. } = s {
            owns &= if *decl == var { fresh(init) } else { !copies(init) };
        }
    });
    scan_stmt(&f.body, &mut |e, _| match e {
        Expr::Binary { op, l, r, .. } if op == "=" => owns &= if is_var(l) { fresh(r) } else { !copies(r) },
        // `p += 1`, `p++`: it no longer points at the start of a block.
        Expr::Binary { op, l, .. } if is_var(l) && op.ends_with('=') && !matches!(op.as_str(), "==" | "!=" | "<=" | ">=") => owns = false,
        Expr::Unary { op, e, .. } if is_var(e) && (op.contains("++") || op.contains("--")) => owns = false,
        _ => {}
    });
    owns
}

fn at(f: &Function, rule: &str, severity: &str, pos: Pos, message: String, notes: Vec<Note>) -> Finding {
    Finding {
        rule: rule.to_string(),
        severity: severity.to_string(),
        file: f.file.clone(),
        line: pos.line,
        col: pos.col,
        function: f.name.clone(),
        message,
        notes,
    }
}

/// True when the expression names something: a variable, a member, an enumerator.
/// Two numbers that are equal are not one thing written twice.
fn names_something(e: &Expr) -> bool {
    let mut found = false;
    scan_expr(e, Mention::Other, &mut |e, _| {
        found |= matches!(e, Expr::Ref { .. } | Expr::Member { .. } | Expr::Int { name: Some(_), .. });
    });
    found
}

/// `a || b || a`, `x - x`: one operand written twice.
fn same_operands(f: &Function, e: &Expr, out: &mut Vec<Finding>) {
    let Expr::Binary { op, l, r, pos, .. } = e else { return };
    if f.template || !matches!(op.as_str(), "&&" | "||" | "&" | "|" | "-" | "/" | "%" | "^") {
        return;
    }
    if !r.pure(f) || !names_something(r) || r.from_macro() {
        return;
    }
    // In a chain, the right operand against every one before it.
    fn chain<'a>(e: &'a Expr, op: &str, out: &mut Vec<&'a Expr>) {
        match e {
            Expr::Binary { op: inner, l, r, .. } if inner == op && matches!(op, "&&" | "||" | "&" | "|") => {
                chain(l, op, out);
                chain(r, op, out);
            }
            other => out.push(other),
        }
    }
    let mut before = Vec::new();
    chain(l, op, &mut before);
    let Some(twin) = before.into_iter().find(|b| b.same(r)) else { return };
    if twin.from_macro() || pos.in_macro {
        return;
    }
    let message = match name(f, r) {
        Some(shown) => format!("'{shown}' is on both sides of '{op}'"),
        None => format!("the same expression is on both sides of '{op}'"),
    };
    let notes = if twin.pos().line != r.pos().line { vec![Note { line: twin.pos().line, text: "it is written here as well".to_string() }] } else { Vec::new() };
    out.push(at(f, "abyss.same-operands", "note", r.pos(), message, notes));
}

fn is_empty(s: &Stmt) -> bool {
    match s {
        Stmt::Empty { .. } => true,
        Stmt::Block { body, .. } => body.iter().all(is_empty),
        _ => false,
    }
}

/// `if (a) X else X`, and `if (a) ... else if (a) ...`.
fn same_branches(f: &Function, s: &Stmt, out: &mut Vec<Finding>) {
    let Stmt::If { cond, then, other: Some(other), pos } = s else { return };
    if f.template {
        return;
    }
    if then.same(other) && !is_empty(then) && !then.from_macro() && !other.from_macro() && !pos.in_macro {
        out.push(at(
            f,
            "abyss.duplicate-branch",
            "note",
            *pos,
            "both branches of this 'if' do the same: the condition decides nothing".to_string(),
            vec![Note { line: other.pos().line, text: "the 'else' branch, the same as the first".to_string() }],
        ));
    }
    if !cond.pure(f) || cond.from_macro() || !names_something(cond) {
        return;
    }
    let mut next = &**other;
    while let Stmt::If { cond: later, other: rest, .. } = next {
        if later.same(cond) && !later.from_macro() {
            out.push(at(
                f,
                "abyss.duplicate-condition",
                "warning",
                later.pos(),
                format!("this condition is the same as the one at line {}: where that one is false this one is too, and its branch never runs", cond.pos().line),
                vec![Note { line: cond.pos().line, text: "the same condition, tested first".to_string() }],
            ));
        }
        match rest {
            Some(rest) => next = rest,
            None => break,
        }
    }
}

/// The integer variable an expression reads, under conversions between integer types.
fn int_var(f: &Function, e: &Expr) -> Option<DeclId> {
    match e {
        Expr::Cast { kind, e, .. } if matches!(kind.as_str(), "LValueToRValue" | "IntegralCast" | "NoOp") => int_var(f, e),
        Expr::Ref { decl, .. } => {
            let d = f.decls.get(*decl)?;
            (matches!(d.kind, DeclKind::Local | DeclKind::Param) && matches!(f.ty(d.ty), Type::Int { .. })).then_some(*decl)
        }
        _ => None,
    }
}

/// An object under the view of it as a constant that a call puts around it.
fn object(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { kind, explicit: false, e, .. } if kind == "NoOp" => object(e),
        other => other,
    }
}

fn container_of<'a>(f: &'a Function, e: &Expr) -> &'a str {
    match f.value_ty(e.ty()) {
        Type::Record { container, .. } => container.as_str(),
        _ => "",
    }
}

/// Call `visit` for every expression that is evaluated on every pass through `s`:
/// not what is under an `if`, in a loop that may not run, or behind `&&`, `||`, `?:`.
fn always<'a>(s: &'a Stmt, visit: &mut dyn FnMut(&'a Expr)) {
    match s {
        Stmt::Block { body, .. } => body.iter().for_each(|s| always(s, visit)),
        Stmt::Expr(e) => always_in(e, visit),
        Stmt::Decl { init: Some(e), .. } | Stmt::Return { value: Some(e), .. } => always_in(e, visit),
        Stmt::If { cond, .. } | Stmt::While { cond, .. } | Stmt::Switch { cond, .. } => always_in(cond, visit),
        Stmt::Do { body, cond, .. } => {
            always(body, visit);
            always_in(cond, visit);
        }
        Stmt::For { init, cond, .. } => {
            if let Some(init) = init {
                always(init, visit);
            }
            if let Some(cond) = cond {
                always_in(cond, visit);
            }
        }
        _ => {}
    }
}

/// `for (i = 0; i <= v.size(); i++) ... v[i]`: on the last pass `i` is `v.size()`.
fn size_as_index(f: &Function, s: &Stmt, out: &mut Vec<Finding>) {
    let Stmt::For { cond: Some(Expr::Binary { op, l, r, .. }), body, pos, .. } = s else { return };
    let (index, size) = match op.as_str() {
        "<=" => (l, r),
        ">=" => (r, l),
        _ => return,
    };
    let Some(var) = int_var(f, index) else { return };
    let size = match &**size {
        Expr::Cast { kind, e, .. } if matches!(kind.as_str(), "IntegralCast" | "NoOp") => &**e,
        other => other,
    };
    let Expr::MemberCall { method, object: Some(container), args, .. } = size else { return };
    let container = object(container);
    let kind = container_of(f, container);
    if !matches!(method.as_str(), "size" | "length") || !args.is_empty() || !container.pure(f) {
        return;
    }
    if !matches!(kind, "vector" | "deque" | "array" | "basic_string" | "basic_string_view" | "span") {
        return;
    }
    // Every pass has to get to the access, and the last one with the index and the
    // container as the condition left them.
    if leaves_early(body) || has_continue(body) {
        return;
    }
    let mut changed = false;
    scan_stmt(body, &mut |e, how| match e {
        Expr::Ref { decl, .. } if *decl == var && how != Mention::Read => changed = true,
        Expr::MemberCall { method, object: Some(o), .. } if !keeps_size(method) && object(o).same(container) => changed = true,
        Expr::OpCall { op, args, .. } if operator_assigns(op) && args.first().is_some_and(|o| object(o).same(container)) => changed = true,
        Expr::Other { what, .. } if what == "lambda" => changed = true,
        _ => {}
    });
    if changed {
        return;
    }
    let mut found: Option<(Pos, bool)> = None;
    always(body, &mut |e| {
        let (o, i, throws) = match e {
            Expr::OpCall { op, args, .. } if op == "[]" && args.len() == 2 => (&args[0], &args[1], false),
            Expr::MemberCall { method, object: Some(o), args, .. } if method == "at" && args.len() == 1 => (&**o, &args[0], true),
            _ => return,
        };
        // A string has its terminator at [size()].
        if found.is_none() && int_var(f, i) == Some(var) && object(o).same(container) && (throws || !kind.starts_with("basic_string")) {
            found = Some((e.pos(), throws));
        }
    });
    let Some((place, throws)) = found else { return };
    if place.in_macro {
        return;
    }
    let i = &f.decls[var].name;
    let c = name(f, container).unwrap_or_else(|| "the container".to_string());
    out.push(at(
        f,
        "abyss.container-index",
        "warning",
        place,
        format!(
            "'{i}' reaches {c}.{method}() on the last pass of the loop, one past the last element of '{c}'{}",
            if throws { ": at() throws std::out_of_range" } else { "" }
        ),
        vec![Note { line: pos.line, text: format!("the loop runs while '{i}' <= {c}.{method}()") }],
    ));
}

/// What a statement is followed by, from the inside out.
enum Frame<'a> {
    /// The statements after it in its block.
    Rest(&'a [Stmt]),
    /// A loop around it: what runs between two passes.
    Loop { inc: Option<&'a Expr>, cond: Option<&'a Expr> },
    /// A construct that is not followed further.
    Wall,
}

enum Next<'a> {
    Stmt(&'a Stmt),
    Header(&'a Expr),
    /// The start of the next pass of the loop the walk began in.
    Again,
}

fn walk<'a>(s: &'a Stmt, frames: &mut Vec<Frame<'a>>, visit: &mut dyn FnMut(&'a Stmt, &[Frame<'a>])) {
    visit(s, frames);
    match s {
        Stmt::Block { body, .. } => {
            for (i, child) in body.iter().enumerate() {
                frames.push(Frame::Rest(&body[i + 1..]));
                walk(child, frames, visit);
                frames.pop();
            }
        }
        Stmt::If { then, other, .. } => {
            walk(then, frames, visit);
            if let Some(other) = other {
                walk(other, frames, visit);
            }
        }
        Stmt::For { cond, inc, body, .. } => {
            frames.push(Frame::Loop { inc: inc.as_ref(), cond: cond.as_ref() });
            walk(body, frames, visit);
            frames.pop();
        }
        Stmt::While { cond, body, .. } | Stmt::Do { body, cond, .. } => {
            frames.push(Frame::Loop { inc: None, cond: Some(cond) });
            walk(body, frames, visit);
            frames.pop();
        }
        Stmt::Case { body, .. } | Stmt::Default { body, .. } | Stmt::Label { body, .. } => walk(body, frames, visit),
        // Where a `break` in a switch goes, and what an unknown statement does with
        // its parts, is not followed.
        Stmt::Switch { body, .. } => {
            frames.push(Frame::Wall);
            walk(body, frames, visit);
            frames.pop();
        }
        Stmt::Other { children, .. } => {
            for child in children {
                frames.push(Frame::Wall);
                walk(child, frames, visit);
                frames.pop();
            }
        }
        _ => {}
    }
}

/// What runs after a statement, in order, as far as it is certain: up to the header of
/// the first loop around it, or through the loops to the end of `frames` when
/// `through` is set, which ends the list with `Again`. A statement that can lead out
/// (a `break`, a `return`, a `throw`) is the last one listed.
fn following<'a>(frames: &[Frame<'a>], through: bool) -> Vec<Next<'a>> {
    let mut out = Vec::new();
    // After a `continue`: straight to the loop.
    let mut skipping = false;
    for frame in frames.iter().rev() {
        match frame {
            Frame::Rest(_) if skipping => {}
            Frame::Rest(rest) => {
                for s in rest.iter() {
                    if matches!(s, Stmt::Continue { .. }) {
                        skipping = true;
                        break;
                    }
                    out.push(Next::Stmt(s));
                    if leaves_early(s) {
                        return out;
                    }
                }
            }
            Frame::Loop { inc, cond } => {
                skipping = false;
                out.extend(inc.iter().chain(cond.iter()).map(|e| Next::Header(e)));
                if !through {
                    return out;
                }
            }
            Frame::Wall => return out,
        }
    }
    if through {
        out.push(Next::Again);
    }
    out
}

/// The variable an argument hands over, under the conversions a call puts around it:
/// an iterator made a constant one is a construction with one argument.
fn handed_over(e: &Expr) -> Option<DeclId> {
    match e {
        Expr::Cast { e, .. } => handed_over(e),
        Expr::Construct { args, .. } if args.len() == 1 => handed_over(&args[0]),
        Expr::Ref { decl, .. } => Some(*decl),
        _ => None,
    }
}

/// `v.erase(it)` and then `it` again: erase leaves the iterator it is given invalid.
fn erased_and_used(f: &Function, out: &mut Vec<Finding>) {
    let mut frames = Vec::new();
    walk(&f.body, &mut frames, &mut |s, frames| {
        let Stmt::Expr(Expr::MemberCall { method, object: Some(container), args, pos, .. }) = s else { return };
        if method != "erase" || args.len() != 1 || pos.in_macro {
            return;
        }
        let kind = container_of(f, object(container));
        if !matches!(
            kind,
            "vector" | "deque" | "list" | "basic_string" | "map" | "multimap" | "set" | "multiset" | "unordered_map" | "unordered_multimap"
                | "unordered_set" | "unordered_multiset"
        ) {
            return;
        }
        let Some(it) = handed_over(&args[0]) else { return };
        let Some(decl) = f.decls.get(it) else { return };
        if !matches!(decl.kind, DeclKind::Local | DeclKind::Param) || !matches!(f.ty(decl.ty), Type::Record { .. }) {
            return;
        }
        let next = following(frames, false);
        let is_it = |e: &Expr| matches!(e, Expr::Ref { decl, .. } if *decl == it);
        // Given a new value first, it is a valid iterator again.
        let renewed = |e: &Expr| match e {
            Expr::OpCall { op, args, .. } => op == "=" && args.first().is_some_and(is_it),
            Expr::Binary { op, l, .. } => op == "=" && is_it(l),
            _ => false,
        };
        for step in next {
            let (mentioned, fresh, header) = match step {
                Next::Stmt(s) => {
                    let mut line = None;
                    scan_stmt(s, &mut |e, _| {
                        if is_it(e) && line.is_none() {
                            line = Some(e.pos().line);
                        }
                    });
                    (line, matches!(s, Stmt::Expr(e) if renewed(e)) || matches!(s, Stmt::Decl { decl, .. } if *decl == it), false)
                }
                Next::Header(e) => {
                    let mut line = None;
                    scan_expr(e, Mention::Other, &mut |e, _| {
                        if is_it(e) && line.is_none() {
                            line = Some(e.pos().line);
                        }
                    });
                    (line, renewed(e), true)
                }
                Next::Again => (None, false, false),
            };
            let Some(line) = mentioned else { continue };
            if fresh {
                return;
            }
            let name = &decl.name;
            out.push(at(
                f,
                "abyss.iterator-invalid",
                "warning",
                *pos,
                format!(
                    "'{name}' no longer refers to an element after this erase, and {} at line {line}; erase returns the iterator to go on with",
                    if header { "the loop goes on from it" } else { "it is used again" }
                ),
                vec![Note { line, text: format!("'{name}' is used here, after it was erased") }],
            ));
            return;
        }
    });
}

/// `for (x : v) ... v.push_back(y)`: the loop holds iterators into `v`, and what
/// changes the number of elements of a vector, a deque or a string leaves them invalid.
fn changed_in_its_loop(f: &Function, s: &Stmt, out: &mut Vec<Finding>) {
    let Stmt::Other { what, children, pos } = s else { return };
    if what != "CXXForRangeStmt" || pos.in_macro {
        return;
    }
    // The loop's own variable for what it goes through, and its body, which is last.
    let range = children.iter().find_map(|child| match child {
        Stmt::Decl { decl, init: Some(init), .. } if f.decls.get(*decl).is_some_and(|d| d.name.starts_with("__range")) => Some(init),
        _ => None,
    });
    let (Some(range), Some(body)) = (range, children.last()) else { return };
    let container = object(range);
    if !matches!(container_of(f, container), "vector" | "deque" | "basic_string") || !container.pure(f) {
        return;
    }
    let mut frames = Vec::new();
    let mut done = false;
    walk(body, &mut frames, &mut |s, frames| {
        let e = match s {
            Stmt::Expr(e) => e,
            Stmt::Decl { init: Some(e), .. } => e,
            _ => return,
        };
        if done {
            return;
        }
        let mut change: Option<(Pos, String)> = None;
        scan_expr(e, Mention::Other, &mut |e, _| match e {
            Expr::MemberCall { method, object: Some(o), pos, .. }
                if matches!(
                    method.as_str(),
                    "push_back" | "emplace_back" | "push_front" | "emplace_front" | "insert" | "emplace" | "erase" | "clear" | "resize"
                        | "pop_back" | "pop_front" | "assign" | "append" | "reserve" | "shrink_to_fit"
                ) && object(o).same(container) =>
            {
                change.get_or_insert((*pos, method.clone()));
            }
            _ => {}
        });
        let Some((place, method)) = change else { return };
        // It only matters if the loop goes on after it.
        if place.in_macro || !matches!(following(frames, true).last(), Some(Next::Again)) {
            return;
        }
        done = true;
        let c = name(f, container).unwrap_or_else(|| "the container".to_string());
        out.push(at(
            f,
            "abyss.iterator-invalid",
            "warning",
            place,
            format!("{method} changes '{c}' while a loop goes through it: the loop's place in '{c}' is no longer valid when it goes on"),
            vec![Note { line: pos.line, text: format!("the loop over '{c}'") }],
        ));
    });
}

/// A constructor that leaves members of its class without a value.
fn members_without_value(f: &Function, out: &mut Vec<Finding>) {
    let Some(ctor) = &f.ctor else { return };
    if ctor.union || ctor.delegates {
        return;
    }
    let scalar = |ty| matches!(f.ty(ty), Type::Int { .. } | Type::Bool | Type::Enum { .. } | Type::Float { .. } | Type::Pointer { .. });
    let mut missing: Vec<&str> = ctor.fields.iter().filter(|field| !field.given && scalar(field.ty)).map(|field| field.name.as_str()).collect();
    if missing.is_empty() {
        return;
    }
    // What the body does: a member it writes, or lets anything else write, has its
    // value from there; and once the object as a whole goes anywhere (a member
    // function, `*this = ...`, `memset(this, ...)`) any member may.
    let (mut whole, mut this, mut through_this) = (false, 0, 0);
    scan_stmt(&f.body, &mut |e, how| match e {
        Expr::This { .. } => this += 1,
        Expr::Member { base, field, .. } if matches!(strip_pointer_casts(base), Expr::This { .. }) => {
            through_this += 1;
            if how != Mention::Read {
                missing.retain(|name| name != field);
            }
        }
        Expr::Other { what, .. } if what == "lambda" => whole = true,
        _ => {}
    });
    if whole || this != through_this || missing.is_empty() {
        return;
    }
    let list = match missing.as_slice() {
        [one] => format!("'{one}'"),
        [first, second] => format!("'{first}' and '{second}'"),
        [first, second, third] => format!("'{first}', '{second}' and '{third}'"),
        [first, second, rest @ ..] => format!("'{first}', '{second}' and {} more", rest.len()),
        [] => return,
    };
    out.push(at(
        f,
        "abyss.member-uninit",
        "note",
        Pos { line: f.line, col: f.col, in_macro: false },
        format!("this constructor of '{}' gives {list} no value: {} whatever was in memory", ctor.class, if missing.len() == 1 { "it holds" } else { "they hold" }),
        Vec::new(),
    ));
}
