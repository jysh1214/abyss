//! What the variables of a function hold as its code runs, and the defects that follow
//! from that: an index outside its array, an access past the end of an allocation,
//! arithmetic that does not fit its type, memory that was asked for and used unasked.
//!
//! The code is walked once, in the order it is written. A variable has a value here when
//! the code says what it is: a constant it was given, the range a counted loop runs
//! through, what a condition leaves of it. Everything else is unknown, and nothing is
//! reported about what is unknown: a finding is about a value the program does take.

use crate::tree::{Decl, DeclId, DeclKind, Expr, Function, Pos, Stmt, Type, TypeId};
use crate::{Finding, Note};
use std::collections::{HashMap, HashSet};

/// The values an integer can have at a point of the program.
#[derive(Debug, Clone, PartialEq)]
pub struct Range {
    pub lo: i128,
    pub hi: i128,
    /// Both ends are values the program takes whenever it gets here (or, in a loop,
    /// whenever the loop runs to its end). A range that is only a bound is not exact.
    pub exact: bool,
    /// The loop whose counter this is or was computed from: its line, and whether the
    /// loop can be left before its end.
    pub counter: Option<(u32, bool)>,
    /// The line of the condition that left the variable with these values, when it is
    /// a condition that did.
    pub tested: Option<u32>,
}

impl Range {
    fn single(value: i128) -> Range {
        Range { lo: value, hi: value, exact: true, counter: None, tested: None }
    }

    fn value(&self) -> Option<i128> {
        (self.lo == self.hi).then_some(self.lo)
    }

    fn bound(lo: i128, hi: i128) -> Range {
        Range { lo, hi, exact: lo == hi, counter: None, tested: None }
    }
}

/// An allocation that can fail, whose result has not been tested yet.
#[derive(Debug, Clone, PartialEq)]
struct Unchecked {
    what: String,
    line: u32,
}

#[derive(Debug, Clone, PartialEq)]
enum Target {
    Unknown,
    /// A variable, all of it.
    Object { decl: DeclId, bytes: u64 },
    /// Memory from an allocation, of as many bytes as the code asked for, when it says.
    Block { bytes: Option<i128>, what: String, line: u32 },
    /// A string literal.
    Text { bytes: u64 },
}

#[derive(Debug, Clone, PartialEq)]
struct Pointer {
    to: Target,
    /// Bytes from the start of what it points into.
    off: Option<Range>,
    unchecked: Option<Unchecked>,
}

impl Pointer {
    fn unknown() -> Pointer {
        Pointer { to: Target::Unknown, off: None, unchecked: None }
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Unknown,
    Int(Range),
    Ptr(Pointer),
    /// A container of the C++ library: how many elements it has.
    Size(Range),
}

#[derive(Debug, Clone, Default)]
struct State {
    vars: HashMap<DeclId, Val>,
    /// Pointers that memory was reached through since they were last given a value,
    /// with nothing known about them: the line of the first such use.
    used: HashMap<DeclId, u32>,
    /// Pointers a test has shown not to be null.
    tested: HashSet<DeclId>,
    /// This point is not reached: after a return, in a branch that cannot be taken.
    dead: bool,
}

impl State {
    fn get(&self, decl: DeclId) -> Val {
        self.vars.get(&decl).cloned().unwrap_or(Val::Unknown)
    }

    /// What is known of the value the variable has, which stays the same value.
    fn set(&mut self, decl: DeclId, value: Val) {
        match value {
            Val::Unknown => {
                self.vars.remove(&decl);
            }
            known => {
                self.vars.insert(decl, known);
            }
        }
    }

    /// The variable is given another value.
    fn assign(&mut self, decl: DeclId, value: Val) {
        self.used.remove(&decl);
        self.tested.remove(&decl);
        self.set(decl, value);
    }

    fn forget(&mut self, decls: &HashSet<DeclId>) {
        self.vars.retain(|decl, _| !decls.contains(decl));
        self.used.retain(|decl, _| !decls.contains(decl));
        self.tested.retain(|decl| !decls.contains(decl));
    }
}

fn join_val(a: &Val, b: &Val) -> Val {
    match (a, b) {
        _ if a == b => a.clone(),
        (Val::Int(x), Val::Int(y)) => Val::Int(Range { exact: false, ..Range::bound(x.lo.min(y.lo), x.hi.max(y.hi)) }),
        (Val::Size(x), Val::Size(y)) => Val::Size(Range { exact: false, ..Range::bound(x.lo.min(y.lo), x.hi.max(y.hi)) }),
        (Val::Ptr(x), Val::Ptr(y)) if x.to == y.to => Val::Ptr(Pointer {
            to: x.to.clone(),
            off: match (&x.off, &y.off) {
                (Some(p), Some(q)) if p == q => Some(p.clone()),
                (Some(p), Some(q)) => Some(Range { exact: false, ..Range::bound(p.lo.min(q.lo), p.hi.max(q.hi)) }),
                _ => None,
            },
            unchecked: x.unchecked.clone().or_else(|| y.unchecked.clone()),
        }),
        _ => Val::Unknown,
    }
}

/// What holds where two ways through the code meet.
fn join(a: State, b: State) -> State {
    if a.dead {
        return b;
    }
    if b.dead {
        return a;
    }
    let mut vars = HashMap::new();
    for (decl, x) in &a.vars {
        if let Some(y) = b.vars.get(decl) {
            match join_val(x, y) {
                Val::Unknown => {}
                known => {
                    vars.insert(*decl, known);
                }
            }
        }
    }
    // What holds on both ways holds after them.
    let used = a.used.iter().filter_map(|(decl, line)| b.used.get(decl).map(|other| (*decl, *line.min(other)))).collect();
    let tested = a.tested.intersection(&b.tested).copied().collect();
    State { vars, used, tested, dead: false }
}

/// A loop that counts: its variable starts at a known value and is changed by a fixed
/// step, and nowhere else, until a comparison with a known bound fails.
struct Counted {
    var: DeclId,
    first: i128,
    last: i128,
    /// What the variable is when the loop has run to its end.
    after: i128,
    /// How many times the body runs when the loop runs to its end.
    passes: i128,
    /// No pass at all: the condition fails at once.
    never: bool,
}

/// What is known of the other functions of the translation unit.
#[derive(Debug, Default)]
pub struct Summaries {
    /// Functions that return the same number whatever they are given, by the name
    /// the source calls them by.
    pub constants: HashMap<String, i128>,
}

/// The number a function returns, when its body is one `return` of a number.
pub fn constant_result(f: &Function) -> Option<i128> {
    let value = match &f.body {
        Stmt::Block { body, .. } => match body.as_slice() {
            [Stmt::Return { value: Some(value), .. }] => value,
            _ => return None,
        },
        Stmt::Return { value: Some(value), .. } => value,
        _ => return None,
    };
    let none = Summaries::default();
    let mut flow = Flow::new(f, &none);
    match flow.eval(value, &mut State::default()) {
        Val::Int(range) if flow.findings.is_empty() => range.value(),
        _ => None,
    }
}

pub struct Flow<'a> {
    f: &'a Function,
    others: &'a Summaries,
    /// Variables whose value only changes where the code assigns to them by name.
    tracked: Vec<bool>,
    pub findings: Vec<Finding>,
    reported: HashSet<(&'static str, u32, u32)>,
    /// The `&&` and `||` that were looked at as a whole, by where they are.
    chains: HashSet<(u32, u32)>,
}

impl<'a> Flow<'a> {
    pub fn new(f: &'a Function, others: &'a Summaries) -> Flow<'a> {
        let mut flow = Flow { f, others, tracked: Vec::new(), findings: Vec::new(), reported: HashSet::new(), chains: HashSet::new() };
        flow.tracked = flow.trackable();
        flow
    }

    pub fn run(mut self) -> Vec<Finding> {
        let mut state = State::default();
        let body = &self.f.body;
        self.stmt(body, &mut state);
        self.findings
    }

    // ---- which variables can be followed

    /// A variable can be followed when every mention of it is a read of its value, an
    /// assignment to it, or an increment: then nothing changes it behind the code's
    /// back. Taking its address, binding a reference to it, passing it where a
    /// reference is expected all show as a mention that is none of those.
    ///
    /// A container of the C++ library can be followed for its size when it is a local
    /// variable and every mention of it is a call of one of its member functions, a
    /// subscript, or a use that cannot change it.
    fn trackable(&self) -> Vec<bool> {
        let sized: Vec<bool> = self.f.decls.iter().map(|d: &Decl| d.kind == DeclKind::Local && !d.volatile && self.sized(d.ty)).collect();
        let mut ok: Vec<bool> = self
            .f
            .decls
            .iter()
            .zip(&sized)
            .map(|(d, sized)| {
                *sized
                    || matches!(d.kind, DeclKind::Local | DeclKind::Param)
                        && !d.volatile
                        && matches!(self.f.ty(d.ty), Type::Int { .. } | Type::Bool | Type::Enum { .. } | Type::Pointer { .. })
            })
            .collect();
        let mut opaque = false;
        scan_stmt(&self.f.body, &mut |e: &Expr, how: Mention| {
            match e {
                Expr::Ref { decl, .. } => {
                    let container = sized.get(*decl).copied().unwrap_or(false);
                    let lost = match how {
                        Mention::Other => true,
                        Mention::Whole => !container,
                        Mention::Read => container,
                        Mention::Write => false,
                    };
                    if let (true, Some(flag)) = (lost, ok.get_mut(*decl)) {
                        *flag = false;
                    }
                }
                // A lambda can capture anything by reference, and its body is not here.
                Expr::Other { what, .. } if what == "lambda" => opaque = true,
                _ => {}
            }
        });
        if opaque {
            ok.iter_mut().for_each(|flag| *flag = false);
        }
        ok
    }

    fn is_tracked(&self, decl: DeclId) -> bool {
        self.tracked.get(decl).copied().unwrap_or(false)
    }

    /// A container whose number of elements changes as the program runs.
    fn sized(&self, ty: TypeId) -> bool {
        matches!(self.f.ty(ty), Type::Record { container, .. } if matches!(container.as_str(), "vector" | "deque" | "basic_string"))
    }

    /// The container variable an expression names, when its size is followed.
    fn container_var(&self, e: &Expr) -> Option<DeclId> {
        match e {
            Expr::Cast { kind, explicit: false, e, .. } if kind == "NoOp" => self.container_var(e),
            Expr::Ref { decl, .. } if self.is_tracked(*decl) && self.sized(self.f.decls[*decl].ty) => Some(*decl),
            _ => None,
        }
    }

    // ---- reporting

    fn report(&mut self, rule: &'static str, severity: &'static str, at: Pos, message: String, notes: Vec<Note>) {
        if at.line == 0 || !self.reported.insert((rule, at.line, at.col)) {
            return;
        }
        self.findings.push(Finding {
            rule: rule.to_string(),
            severity: severity.to_string(),
            file: self.f.file.clone(),
            line: at.line,
            col: at.col,
            function: self.f.name.clone(),
            message,
            notes,
        });
    }

    fn show(&self, e: &Expr) -> Option<String> {
        self.f.show(e)
    }

    fn named(&self, e: &Expr, otherwise: &str) -> String {
        match self.show(e) {
            Some(text) => format!("'{text}'"),
            None => otherwise.to_string(),
        }
    }

    /// The note that says where a value comes from, when it is a loop's counter.
    fn loop_note(&self, range: &Range, index: &Expr) -> Vec<Note> {
        match range.counter {
            Some((line, early)) => vec![Note {
                line,
                text: format!(
                    "{} goes from {} to {} in this loop{}",
                    self.named(index, "the index"),
                    range.lo,
                    range.hi,
                    if early { ", if the loop is not left before its end" } else { "" }
                ),
            }],
            None => Vec::new(),
        }
    }

    // ---- statements

    fn stmts(&mut self, body: &[Stmt], st: &mut State) {
        for s in body {
            self.stmt(s, st);
        }
    }

    fn stmt(&mut self, s: &Stmt, st: &mut State) {
        match s {
            Stmt::Block { body, .. } => self.stmts(body, st),
            Stmt::Decl { decl, init, .. } => {
                let mut value = match init {
                    Some(init) => self.eval(init, st),
                    None => Val::Unknown,
                };
                if let (Some(init), true) = (init, self.f.decls.get(*decl).is_some_and(|d| self.sized(d.ty))) {
                    value = self.initial_size(init, st);
                }
                if self.is_tracked(*decl) {
                    st.assign(*decl, value);
                }
            }
            Stmt::Expr(e) => {
                self.eval(e, st);
            }
            Stmt::If { cond, then, other, .. } => {
                self.test(cond, st);
                let mut yes = self.narrow(cond, st, true);
                let mut no = self.narrow(cond, st, false);
                self.stmt(then, &mut yes);
                if let Some(other) = other {
                    self.stmt(other, &mut no);
                }
                *st = join(yes, no);
            }
            Stmt::For { init, cond, inc, body, pos } => {
                if let Some(init) = init {
                    self.stmt(init, st);
                }
                let counted = match cond {
                    Some(cond) if !st.dead => self.counted(cond, inc.as_ref(), body, st),
                    _ => None,
                };
                match counted {
                    Some(loop_) => self.counted_loop(&loop_, cond.as_ref(), inc.as_ref(), body, *pos, st),
                    None => self.plain_loop(cond.as_ref(), inc.as_ref(), body, false, st),
                }
            }
            Stmt::While { cond, body, pos } => {
                let counted = if st.dead { None } else { self.counted(cond, None, body, st) };
                match counted {
                    Some(loop_) => self.counted_loop(&loop_, Some(cond), None, body, *pos, st),
                    None => self.plain_loop(Some(cond), None, body, false, st),
                }
            }
            Stmt::Do { body, cond, .. } => self.plain_loop(Some(cond), None, body, true, st),
            Stmt::Switch { cond, body, .. } => {
                self.eval(cond, st);
                if st.dead {
                    return;
                }
                // Which case is taken is not followed: what the body assigns is unknown
                // in it and after it.
                let changed = assigned(body);
                st.forget(&changed);
                let mut inside = st.clone();
                self.stmt(body, &mut inside);
            }
            Stmt::Case { lo, hi, body, .. } => {
                // A case is where the switch jumps in: whatever came before in the body.
                st.dead = false;
                for e in [lo, hi].into_iter().flatten() {
                    self.eval(e, st);
                }
                self.stmt(body, st);
            }
            Stmt::Default { body, .. } => {
                st.dead = false;
                self.stmt(body, st);
            }
            Stmt::Break { .. } | Stmt::Continue { .. } | Stmt::Goto { .. } => st.dead = true,
            Stmt::Return { value, .. } => {
                if let Some(value) = value {
                    self.eval(value, st);
                }
                st.dead = true;
            }
            Stmt::Label { body, .. } => {
                // A jump can arrive here from anywhere, with anything.
                *st = State::default();
                self.stmt(body, st);
            }
            Stmt::Empty { .. } => {}
            Stmt::Other { children, .. } => {
                let mut changed = HashSet::new();
                for child in children {
                    changed.extend(assigned(child));
                }
                st.forget(&changed);
                for child in children {
                    let mut inside = st.clone();
                    inside.dead = false;
                    self.stmt(child, &mut inside);
                }
                st.forget(&changed);
            }
        }
    }

    /// A loop that is not a counted one: what it assigns is unknown in it and after it.
    fn plain_loop(&mut self, cond: Option<&Expr>, inc: Option<&Expr>, body: &Stmt, body_first: bool, st: &mut State) {
        if st.dead {
            return;
        }
        let mut changed = assigned(body);
        for e in [cond, inc].into_iter().flatten() {
            changed.extend(assigned_in_expr(e));
        }
        st.forget(&changed);
        let mut inside = st.clone();
        if let (Some(cond), false) = (cond, body_first) {
            self.test(cond, &mut inside);
            inside = self.narrow(cond, &inside, true);
        }
        self.stmt(body, &mut inside);
        // A `continue` comes here as well, from wherever it was: all that is known then
        // is what was known when the pass began.
        if inside.dead || has_continue(body) {
            inside = st.clone();
        }
        inside.forget(&changed);
        if let Some(inc) = inc {
            self.eval(inc, &mut inside);
        }
        if let (Some(cond), true) = (cond, body_first) {
            self.test(cond, &mut inside);
        }
        st.forget(&changed);
        // Left by its condition and by nothing else, the loop ends with the condition false.
        if let (Some(cond), false) = (cond, leaves_early(body)) {
            let mut done = st.clone();
            done.forget(&changed);
            *st = self.narrow(cond, &done, false);
            st.dead = false;
        }
    }

    /// Whether `for (...; cond; inc) body` counts, judged where the loop begins.
    ///
    /// The step is in the loop's header (`for (...; ...; i++)`), or it is one statement
    /// of the body that every pass runs once (`while (i < n) { ...; i++; }`).
    fn counted(&mut self, cond: &Expr, inc: Option<&Expr>, body: &Stmt, st: &State) -> Option<Counted> {
        let Expr::Binary { op, l, r, .. } = cond else { return None };
        let (var, bound, op) = match (self.counter_of(l), self.counter_of(r)) {
            (Some(var), None) => (var, r, op.as_str()),
            (None, Some(var)) => (var, l, flip(op)?),
            _ => return None,
        };
        if !self.is_tracked(var) {
            return None;
        }
        // The bound must be what it is throughout: nothing the loop assigns.
        let mut changed = assigned(body);
        if let Some(inc) = inc {
            changed.extend(assigned_in_expr(inc));
        }
        if mentions_any(bound, &changed) {
            return None;
        }
        let Val::Int(start) = st.get(var) else { return None };
        let first = start.value()?;
        let mut probe = st.clone();
        let limit = match self.quiet(|flow| flow.eval(bound, &mut probe)) {
            Val::Int(range) => range.value()?,
            _ => return None,
        };
        changed.remove(&var);
        let step = self.lone_step(var, inc, body, &changed, st)?;
        if step == 0 {
            return None;
        }
        let holds = |v: i128| match op {
            "<" => v < limit,
            "<=" => v <= limit,
            ">" => v > limit,
            ">=" => v >= limit,
            "!=" => v != limit,
            _ => false,
        };
        if !matches!(op, "<" | "<=" | ">" | ">=" | "!=") {
            return None;
        }
        if !holds(first) {
            return Some(Counted { var, first, last: first, after: first, passes: 0, never: true });
        }
        // How many more passes there are after the first.
        let more = match op {
            "<" if step > 0 => (limit - 1 - first) / step,
            "<=" if step > 0 => (limit - first) / step,
            ">" if step < 0 => (first - limit - 1) / -step,
            ">=" if step < 0 => (first - limit) / -step,
            "!=" if (limit - first) % step == 0 && (limit - first) / step > 0 => (limit - first) / step - 1,
            _ => return None,
        };
        let last = first + more * step;
        // The counter has to stay within its type, or the loop does not end this way.
        let (min, max) = self.f.int_range(self.f.decls.get(var)?.ty)?;
        if last + step < min || last + step > max {
            return None;
        }
        Some(Counted { var, first, last, after: last + step, passes: more + 1, never: false })
    }

    /// By how much every pass of a loop changes `var`, when the loop writes to it in one
    /// place only, by a fixed amount, and every pass gets there once: in the header, or
    /// in a statement of the body that is not under a condition.
    fn lone_step(&mut self, var: DeclId, inc: Option<&Expr>, body: &Stmt, changed: &HashSet<DeclId>, st: &State) -> Option<i128> {
        let is_write = |e: &Expr, how: Mention| how == Mention::Write && matches!(e, Expr::Ref { decl, .. } if *decl == var);
        let mut in_body = 0;
        scan_stmt(body, &mut |e, how| in_body += usize::from(is_write(e, how)));
        let mut in_header = 0;
        if let Some(inc) = inc {
            scan_expr(inc, Mention::Other, &mut |e, how| in_header += usize::from(is_write(e, how)));
        }
        // The amount must be the same on every pass.
        let fixed = |e: &Expr| !mentions_any(e, changed);
        match (in_header, in_body) {
            (1, 0) => {
                // `i++`, or one of `i++, p++`.
                fn operands<'e>(e: &'e Expr, out: &mut Vec<&'e Expr>) {
                    match e {
                        Expr::Binary { op, l, r, .. } if op == "," => {
                            operands(l, out);
                            operands(r, out);
                        }
                        other => out.push(other),
                    }
                }
                let mut all = Vec::new();
                operands(inc?, &mut all);
                all.into_iter().filter(|e| fixed(e)).find_map(|e| self.step_of(e, var, st))
            }
            (0, 1) => {
                // A `continue` would pass the step by, and a label lets a jump repeat it.
                if has_continue(body) || has_label(body) {
                    return None;
                }
                let stmts: &[Stmt] = match body {
                    Stmt::Block { body, .. } => body,
                    other => std::slice::from_ref(other),
                };
                for s in stmts {
                    let Stmt::Expr(e) = s else { continue };
                    if !fixed(e) {
                        continue;
                    }
                    if let Some(step) = self.step_of(e, var, st) {
                        return Some(step);
                    }
                    // `*p++ = 0`, `sum += a[i++]`: inside a statement, where it always runs.
                    let mut step = None;
                    always_in(e, &mut |e| {
                        if let Expr::Unary { op, e, .. } = e {
                            if matches!(&**e, Expr::Ref { decl, .. } if *decl == var) {
                                step = match op.as_str() {
                                    "++x" | "x++" => Some(1),
                                    "--x" | "x--" => Some(-1),
                                    _ => step,
                                };
                            }
                        }
                    });
                    if step.is_some() {
                        return step;
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// The variable a loop's condition compares, under conversions that keep its value.
    fn counter_of(&self, e: &Expr) -> Option<DeclId> {
        match e {
            Expr::Cast { kind, e, .. } if matches!(kind.as_str(), "LValueToRValue" | "NoOp" | "IntegralCast") => self.counter_of(e),
            Expr::Ref { decl, .. } if self.is_tracked(*decl) && self.f.int_range(self.f.decls[*decl].ty).is_some() => Some(*decl),
            _ => None,
        }
    }

    /// By how much `inc` changes `var`: `i++`, `i -= 2`, `i = i + 1`.
    fn step_of(&mut self, inc: &Expr, var: DeclId, st: &State) -> Option<i128> {
        let is_var = |e: &Expr| matches!(e.bare(), Expr::Ref { decl, .. } if *decl == var);
        match inc {
            Expr::Unary { op, e, .. } if is_var(e) => match op.as_str() {
                "++x" | "x++" => Some(1),
                "--x" | "x--" => Some(-1),
                _ => None,
            },
            Expr::Binary { op, l, r, .. } if is_var(l) => {
                let mut probe = st.clone();
                let amount = |flow: &mut Flow<'a>, e: &Expr, probe: &mut State| match flow.quiet(|flow| flow.eval(e, probe)) {
                    Val::Int(range) => range.value(),
                    _ => None,
                };
                match op.as_str() {
                    "+=" => amount(self, r, &mut probe),
                    "-=" => amount(self, r, &mut probe).map(|v| -v),
                    "=" => match strip_int_casts(r) {
                        Expr::Binary { op, l, r, .. } if is_var(strip_int_casts(l)) && (op == "+" || op == "-") => {
                            amount(self, r, &mut probe).map(|v| if op == "-" { -v } else { v })
                        }
                        _ => None,
                    },
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Evaluate without reporting: for a look at what an expression would be.
    fn quiet<T>(&mut self, look: impl FnOnce(&mut Flow<'a>) -> T) -> T {
        let findings = self.findings.len();
        let (reported, chains) = (self.reported.clone(), self.chains.clone());
        let result = look(self);
        self.findings.truncate(findings);
        (self.reported, self.chains) = (reported, chains);
        result
    }

    fn counted_loop(&mut self, c: &Counted, cond: Option<&Expr>, inc: Option<&Expr>, body: &Stmt, at: Pos, st: &mut State) {
        if c.never {
            // The body never runs; the condition was evaluated once.
            if let Some(cond) = cond {
                self.eval(cond, st);
            }
            return;
        }
        let early = leaves_early(body);
        let mut changed = assigned(body);
        if let Some(inc) = inc {
            changed.extend(assigned_in_expr(inc));
        }
        changed.remove(&c.var);
        // What a variable is on the passes, from its first value to its last, and what
        // it is after them.
        let during = |from: i128, to: i128| Range { exact: true, counter: Some((at.line, early)), ..Range::bound(from.min(to), from.max(to)) };
        let after = |from: i128, to: i128| if early { Range { exact: false, ..Range::bound(from.min(to), from.max(to)) } } else { Range::single(to) };
        // Other variables that take one fixed step on every pass go the same way as the
        // counter: a second index, a pointer that walks along.
        let mut others: Vec<(DeclId, Val, Val)> = Vec::new();
        for var in changed.iter().copied().collect::<Vec<_>>() {
            let mut rest = changed.clone();
            rest.remove(&var);
            let Some(step) = self.lone_step(var, inc, body, &rest, st) else { continue };
            match st.get(var) {
                Val::Int(start) => {
                    let (Some(first), Some((min, max))) = (start.value(), self.f.int_range(self.f.decls[var].ty)) else { continue };
                    let end = first + c.passes * step;
                    if end < min || end > max {
                        continue;
                    }
                    others.push((var, Val::Int(during(first, end - step)), Val::Int(after(first, end))));
                }
                Val::Ptr(p) => {
                    let size = self.f.element(self.f.decls[var].ty).and_then(|t| self.f.size_of(t)).map(i128::from);
                    let (Some(first), Some(size)) = (p.off.as_ref().and_then(Range::value), size) else { continue };
                    let end = first + c.passes * step * size;
                    let at_offset = |off: Range| Val::Ptr(Pointer { off: Some(off), ..p.clone() });
                    others.push((var, at_offset(during(first, end - step * size)), at_offset(after(first, end))));
                }
                _ => {}
            }
        }
        for (var, _, _) in &others {
            changed.remove(var);
        }
        st.forget(&changed);
        let mut inside = st.clone();
        inside.set(c.var, Val::Int(during(c.first, c.last)));
        for (var, value, _) in &others {
            inside.set(*var, value.clone());
        }
        if let Some(cond) = cond {
            self.test(cond, &mut inside);
        }
        self.stmt(body, &mut inside);
        st.forget(&changed);
        // Run to its end the counter is one step past the last pass; left early it is
        // anything it was on the way.
        st.assign(c.var, Val::Int(after(c.first, c.after)));
        for (var, _, value) in others {
            st.assign(var, value);
        }
    }

    // ---- conditions

    /// The state with what `cond` being `truth` says about the variables in it.
    fn narrow(&mut self, cond: &Expr, st: &State, truth: bool) -> State {
        let mut out = st.clone();
        if out.dead {
            return out;
        }
        match strip_tests(cond) {
            Expr::Unary { op, e, .. } if op == "!" => return self.narrow(e, st, !truth),
            Expr::Binary { op, l, r, .. } if op == "&&" || op == "||" => {
                // Both sides are known only where the whole says so of each.
                if (op == "&&") == truth {
                    let first = self.narrow(l, st, truth);
                    return self.narrow(r, &first, truth);
                }
            }
            Expr::Binary { op, l, r, pos, .. } if matches!(op.as_str(), "<" | "<=" | ">" | ">=" | "==" | "!=") => {
                let op = if truth { op.as_str() } else { negate(op) };
                if let Some(var) = self.pointer_var(l).or_else(|| self.pointer_var(r)) {
                    // A pointer compared with anything has been looked at.
                    if let Val::Ptr(mut p) = out.get(var) {
                        p.unchecked = None;
                        out.set(var, Val::Ptr(p));
                    }
                    if op == "!=" && (is_null(l) || is_null(r)) {
                        out.tested.insert(var);
                    }
                    return out;
                }
                let sides = [(l, r, Some(op)), (r, l, flip(op))];
                for (var_side, other, op) in sides {
                    let (Some(var), Some(op)) = (self.narrow_var(var_side, &out), op) else { continue };
                    let mut probe = out.clone();
                    let Val::Int(limit) = self.quiet(|flow| flow.eval(other, &mut probe)) else { continue };
                    let current = match out.get(var) {
                        Val::Int(range) => range,
                        _ => match self.f.int_range(self.f.decls[var].ty) {
                            Some((min, max)) => Range { exact: false, ..Range::bound(min, max) },
                            None => continue,
                        },
                    };
                    let mut next = current.clone();
                    match op {
                        "<" => next.hi = next.hi.min(limit.hi - 1),
                        "<=" => next.hi = next.hi.min(limit.hi),
                        ">" => next.lo = next.lo.max(limit.lo + 1),
                        ">=" => next.lo = next.lo.max(limit.lo),
                        "==" => {
                            next.lo = next.lo.max(limit.lo);
                            next.hi = next.hi.min(limit.hi);
                        }
                        "!=" => {
                            if let Some(v) = limit.value() {
                                if next.lo == v {
                                    next.lo += 1;
                                }
                                if next.hi == v {
                                    next.hi -= 1;
                                }
                            }
                        }
                        _ => {}
                    }
                    if next.lo > next.hi {
                        out.dead = true;
                        return out;
                    }
                    // An end the condition moved is an end only if the old range had every
                    // value in between, which a counter does and a bound does not say.
                    if next != current {
                        next.exact = current.exact && (current.counter.is_some() || next.lo == next.hi);
                        if next.lo == next.hi {
                            next.exact = true;
                        }
                        // A bound that is another number on another machine, or under
                        // another configuration, is not one to hold later code to.
                        let portable = !pos.in_macro && !l.from_macro() && !r.from_macro() && !sized(l) && !sized(r);
                        next.tested = portable.then_some(pos.line);
                    }
                    out.set(var, Val::Int(next));
                    return out;
                }
            }
            tested => {
                if let Some(var) = self.pointer_var(tested) {
                    if let Val::Ptr(mut p) = out.get(var) {
                        p.unchecked = None;
                        out.set(var, Val::Ptr(p));
                    }
                    if truth {
                        out.tested.insert(var);
                    }
                } else if let Some(var) = self.narrow_var(tested, &out) {
                    // `if (n)`: zero on one side, and not zero on the other.
                    let current = match out.get(var) {
                        Val::Int(range) => Some(range),
                        _ => None,
                    };
                    let line = Some(tested.pos().line);
                    match (truth, current) {
                        (false, _) => out.set(var, Val::Int(Range { tested: line, ..Range::single(0) })),
                        (true, Some(mut range)) => {
                            if range.lo == 0 && range.hi == 0 {
                                out.dead = true;
                            } else if range.lo == 0 {
                                range.lo = 1;
                                range.exact = range.exact && range.counter.is_some();
                                range.tested = line;
                                out.set(var, Val::Int(range));
                            } else if range.hi == 0 {
                                range.hi = -1;
                                range.exact = range.exact && range.counter.is_some();
                                range.tested = line;
                                out.set(var, Val::Int(range));
                            }
                        }
                        (true, None) => {}
                    }
                }
            }
        }
        out
    }

    /// The integer variable a condition is about, when comparing the converted value is
    /// the same as comparing the variable.
    fn narrow_var(&self, e: &Expr, st: &State) -> Option<DeclId> {
        match e {
            Expr::Cast { kind, e, .. } if matches!(kind.as_str(), "LValueToRValue" | "NoOp") => self.narrow_var(e, st),
            Expr::Cast { kind, e, ty, .. } if kind == "IntegralCast" => {
                let var = self.narrow_var(e, st)?;
                let (min, max) = self.f.int_range(*ty)?;
                // A conversion keeps the value of what fits: all of a narrower type of the
                // same sign, or what is known to be in range.
                let fits = match st.get(var) {
                    Val::Int(range) => range.lo >= min && range.hi <= max,
                    _ => self.f.int_range(self.f.decls[var].ty).is_some_and(|(lo, hi)| lo >= min && hi <= max),
                };
                fits.then_some(var)
            }
            // `if ((n = read(...)) > 0)`: the variable that was just given the value.
            Expr::Binary { op, l, .. } if op == "=" => self.narrow_var(l, st),
            Expr::Ref { decl, .. } if self.is_tracked(*decl) && self.f.int_range(self.f.decls[*decl].ty).is_some() => Some(*decl),
            _ => None,
        }
    }

    fn pointer_var(&self, e: &Expr) -> Option<DeclId> {
        match e {
            Expr::Cast { e, .. } => self.pointer_var(e),
            Expr::Binary { op, l, .. } if op == "=" => self.pointer_var(l),
            Expr::Ref { decl, .. } if self.is_tracked(*decl) && matches!(self.f.ty(self.f.decls[*decl].ty), Type::Pointer { .. }) => Some(*decl),
            _ => None,
        }
    }

    // ---- expressions

    fn eval(&mut self, e: &Expr, st: &mut State) -> Val {
        if st.dead {
            return Val::Unknown;
        }
        match e {
            Expr::Int { value, .. } => Val::Int(Range::single(*value)),
            Expr::SizeOf { value, .. } => Val::Int(Range::single(*value)),
            Expr::Float { .. } | Expr::This { .. } => Val::Unknown,
            Expr::Null { .. } => Val::Ptr(Pointer::unknown()),
            Expr::Str { bytes, .. } => Val::Ptr(Pointer { to: Target::Text { bytes: *bytes }, off: Some(Range::single(0)), unchecked: None }),
            // A name by itself, not read: what it is, is its place.
            Expr::Ref { .. } => Val::Unknown,
            Expr::Cast { kind, explicit, e: inner, ty, pos } => self.cast(kind, inner, *ty, !*explicit, *pos, st),
            Expr::Unary { op, e: inner, ty, pos } => self.unary(op, inner, *ty, *pos, st),
            Expr::Binary { op, l, r, ty, pos } => self.binary(op, l, r, *ty, *pos, st),
            Expr::Cond { cond, then, other, .. } => {
                self.test(cond, st);
                let mut yes = self.narrow(cond, st, true);
                let mut no = self.narrow(cond, st, false);
                let a = self.eval(then, &mut yes);
                let b = self.eval(other, &mut no);
                let value = match (yes.dead, no.dead) {
                    (true, _) => b,
                    (_, true) => a,
                    _ => join_val(&a, &b),
                };
                *st = join(yes, no);
                value
            }
            Expr::Call { name, args, callee, noreturn, pos, .. } => {
                // What these are asked about is looked at by the compiler, and not run.
                if matches!(name.as_deref(), Some("__builtin_constant_p" | "__builtin_object_size" | "__builtin_dynamic_object_size" | "__builtin_classify_type")) {
                    return Val::Unknown;
                }
                if let Some(callee) = callee {
                    self.eval(callee, st);
                }
                let values: Vec<Val> = args.iter().map(|a| self.eval(a, st)).collect();
                let result = match name.as_deref() {
                    Some("__builtin_expect" | "__builtin_expect_with_probability") => values.first().cloned().unwrap_or(Val::Unknown),
                    Some(name) => match (self.others.constants.get(name), self.f.int_range(e.ty())) {
                        // A function of this file that returns one number, always.
                        (Some(value), Some((min, max))) if *value >= min && *value <= max => Val::Int(Range::single(*value)),
                        _ => self.library(name, args, &values, *pos, st),
                    },
                    None => Val::Unknown,
                };
                if *noreturn {
                    st.dead = true;
                }
                result
            }
            Expr::Index { base, index, ty, pos } => {
                self.subscript(base, index, *ty, *pos, false, st);
                Val::Unknown
            }
            Expr::Member { base, arrow, pos, .. } => {
                let value = self.eval(base, st);
                if *arrow {
                    self.reached(base, *pos, st);
                    if let Val::Ptr(p) = &value {
                        let bytes = self.f.element(base.ty()).and_then(|t| self.f.size_of(t));
                        self.used(base, p, bytes, *pos, st);
                    }
                }
                Val::Unknown
            }
            Expr::List { items, .. } | Expr::Construct { args: items, .. } => {
                for item in items {
                    self.eval(item, st);
                }
                Val::Unknown
            }
            Expr::OpCall { op, args, pos, .. } => {
                let values: Vec<Val> = args.iter().map(|a| self.eval(a, st)).collect();
                if let ("[]", [object, index], [_, value]) = (op.as_str(), args.as_slice(), values.as_slice()) {
                    self.element_of(object, index, value, *pos, false, st);
                }
                // An operator that assigns leaves what it assigns to as it sees fit.
                if let (true, Some(Expr::Ref { decl, .. })) = (operator_assigns(op), args.first()) {
                    if self.is_tracked(*decl) {
                        st.assign(*decl, Val::Unknown);
                    }
                }
                Val::Unknown
            }
            Expr::MemberCall { method, object, args, pos, .. } => {
                let var = object.as_deref().and_then(|o| self.container_var(o));
                if let (None, Some(object)) = (var, object) {
                    self.eval(object, st);
                }
                let values: Vec<Val> = args.iter().map(|a| self.eval(a, st)).collect();
                if let ("at", Some(object), [index], [value]) = (method.as_str(), object, args.as_slice(), values.as_slice()) {
                    self.element_of(object, index, value, *pos, true, st);
                }
                let Some(var) = var else {
                    // The size of a std::array is part of its type.
                    return match (method.as_str(), object.as_deref().map(|o| self.f.value_ty(o.ty()))) {
                        ("size", Some(Type::Record { container, count: Some(n), .. })) if container == "array" => Val::Int(Range::single(i128::from(*n))),
                        _ => Val::Unknown,
                    };
                };
                let size = match st.get(var) {
                    Val::Size(range) => Some(range),
                    _ => None,
                };
                let by = |range: Range, n: i128| Range { lo: range.lo + n, hi: range.hi + n, tested: None, ..range };
                let (result, after) = match method.as_str() {
                    "size" | "length" => (size.clone().map(Val::Int).unwrap_or(Val::Unknown), size),
                    "empty" => (
                        match &size {
                            Some(range) if range.hi == 0 => Val::Int(Range::single(1)),
                            Some(range) if range.lo > 0 => Val::Int(Range::single(0)),
                            _ => Val::Int(Range::bound(0, 1)),
                        },
                        size,
                    ),
                    "push_back" | "emplace_back" | "push_front" | "emplace_front" => (Val::Unknown, size.map(|range| by(range, 1))),
                    "pop_back" | "pop_front" => (Val::Unknown, size.filter(|range| range.lo >= 1).map(|range| by(range, -1))),
                    "clear" => (Val::Unknown, Some(Range::single(0))),
                    "resize" => (
                        Val::Unknown,
                        match values.first() {
                            Some(Val::Int(range)) => range.value().map(Range::single),
                            _ => None,
                        },
                    ),
                    other if keeps_size(other) => (Val::Unknown, size),
                    _ => (Val::Unknown, None),
                };
                st.set(var, after.map(Val::Size).unwrap_or(Val::Unknown));
                result
            }
            Expr::New { count, .. } => {
                if let Some(count) = count {
                    self.eval(count, st);
                }
                Val::Ptr(Pointer::unknown())
            }
            Expr::Delete { e, .. } => {
                self.eval(e, st);
                Val::Unknown
            }
            Expr::Other { what, children, .. } => {
                let mut changed = HashSet::new();
                for child in children {
                    changed.extend(assigned(child));
                }
                st.forget(&changed);
                for child in children {
                    self.stmt(child, st);
                }
                st.forget(&changed);
                if what == "CXXThrowExpr" {
                    st.dead = true;
                }
                Val::Unknown
            }
        }
    }

    fn cast(&mut self, kind: &str, inner: &Expr, ty: TypeId, implicit: bool, at: Pos, st: &mut State) -> Val {
        match kind {
            "LValueToRValue" => match inner {
                Expr::Ref { decl, .. } => match self.f.decls.get(*decl) {
                    Some(Decl { value: Some(value), .. }) => Val::Int(Range::single(*value)),
                    _ if self.is_tracked(*decl) => st.get(*decl),
                    _ => Val::Unknown,
                },
                other => {
                    // Reading through a subscript, a dereference, a member: the access is
                    // looked at, and what is read is not known.
                    self.eval(other, st);
                    Val::Unknown
                }
            },
            "ArrayToPointerDecay" => match inner {
                Expr::Ref { decl, ty: array, .. } => match self.f.size_of(*array) {
                    Some(bytes) => Val::Ptr(Pointer { to: Target::Object { decl: *decl, bytes }, off: Some(Range::single(0)), unchecked: None }),
                    None => Val::Ptr(Pointer::unknown()),
                },
                Expr::Str { .. } => self.eval(inner, st),
                other => {
                    self.place(other, st);
                    Val::Ptr(Pointer::unknown())
                }
            },
            "PointerToBoolean" => {
                self.test(inner, st);
                Val::Int(Range::bound(0, 1))
            }
            "NoOp" | "BitCast" => self.eval(inner, st),
            "IntegralCast" => match self.eval(inner, st) {
                Val::Int(range) => match self.f.int_range(ty) {
                    Some((min, max)) if range.lo >= min && range.hi <= max => Val::Int(range),
                    // A single value that does not fit wraps around.
                    Some((min, max)) => match range.value() {
                        Some(value) => {
                            let span = max - min + 1;
                            let wrapped = (value - min).rem_euclid(span) + min;
                            // Nobody wrote this conversion, and what goes in is a value the
                            // program computed, not one the source spells out: bits are
                            // lost. A negative number made unsigned is left alone, as the
                            // way `-1` is written for "all bits".
                            // To a type as wide as the one it comes from, the same bits
                            // are read with another sign, and none are lost.
                            let bits = |ty| match self.f.value_ty(ty) {
                                Type::Int { bits, .. } | Type::Enum { bits, .. } => Some(*bits),
                                _ => None,
                            };
                            let narrower = bits(ty).zip(bits(inner.ty())).is_some_and(|(to, from)| to < from);
                            let lost = narrower && (value > max || (min < 0 && value < min));
                            // Shifting and masking is how the bytes of a number are taken
                            // apart, and the conversion is then the last step of that.
                            let taken_apart = matches!(strip_int_casts(inner), Expr::Binary { op, .. } if matches!(op.as_str(), ">>" | "<<" | "&" | "|" | "^"));
                            if implicit && lost && !taken_apart && !at.in_macro && !self.f.template && reads_a_variable(inner) && !inner.from_macro() {
                                let shown = self.show(inner).filter(|text| *text != value.to_string()).map(|text| format!(" ('{text}')")).unwrap_or_default();
                                let message = format!("{value}{shown} does not fit in '{}', which it is converted to here: it becomes {wrapped}", self.f.type_name(ty));
                                // To an unsigned type the result is defined, and keeping
                                // the low bits may be what is meant.
                                self.report("abyss.conversion-loss", if min < 0 { "warning" } else { "note" }, at, message, Vec::new());
                            }
                            Val::Int(Range::single(wrapped))
                        }
                        None => Val::Unknown,
                    },
                    None => Val::Unknown,
                },
                _ => Val::Unknown,
            },
            _ => {
                self.eval(inner, st);
                Val::Unknown
            }
        }
    }

    fn unary(&mut self, op: &str, inner: &Expr, ty: TypeId, at: Pos, st: &mut State) -> Val {
        match op {
            "*" => {
                let value = self.eval(inner, st);
                self.reached(inner, at, st);
                if let Val::Ptr(p) = &value {
                    let bytes = self.f.size_of(ty);
                    self.used(inner, p, bytes, at, st);
                }
                Val::Unknown
            }
            "&" => match inner {
                // The address of an element is not an access to it, and one past the
                // last element is an address the language allows.
                Expr::Index { base, index, ty, pos } => self.subscript(base, index, *ty, *pos, true, st),
                Expr::Ref { decl, ty, .. } => match self.f.size_of(*ty) {
                    Some(bytes) => Val::Ptr(Pointer { to: Target::Object { decl: *decl, bytes }, off: Some(Range::single(0)), unchecked: None }),
                    None => Val::Ptr(Pointer::unknown()),
                },
                other => {
                    self.place(other, st);
                    Val::Ptr(Pointer::unknown())
                }
            },
            "++x" | "x++" | "--x" | "x--" => {
                let step: i128 = if op.contains('+') { 1 } else { -1 };
                let Expr::Ref { decl, .. } = inner else {
                    self.eval(inner, st);
                    return Val::Unknown;
                };
                if !self.is_tracked(*decl) {
                    return Val::Unknown;
                }
                let old = st.get(*decl);
                let new = match &old {
                    Val::Int(range) => self.arithmetic(if step > 0 { "+" } else { "-" }, range, &Range::single(1), ty, at, None),
                    Val::Ptr(p) => Val::Ptr(self.moved(p, &Range::single(step), self.f.element(ty))),
                    Val::Unknown | Val::Size(_) => Val::Unknown,
                };
                st.assign(*decl, new.clone());
                if op.starts_with('x') {
                    old
                } else {
                    new
                }
            }
            "-" => match self.eval(inner, st) {
                Val::Int(range) => {
                    // The one value of a signed type that has no negative.
                    let least = self.f.int_range(ty).filter(|(min, _)| *min < 0 && range.value() == Some(*min));
                    if let Some((min, max)) = least {
                        let shown = self.show(inner).filter(|text| *text != min.to_string()).map(|text| format!(" ('-{text}')")).unwrap_or_default();
                        let message = format!("-({min}){shown} is {}, which does not fit in '{}': its range ends at {max}", -min, self.f.type_name(ty));
                        self.report("abyss.int-overflow", "warning", at, message, Vec::new());
                        return Val::Unknown;
                    }
                    self.arithmetic("-", &Range::single(0), &range, ty, at, None)
                }
                _ => Val::Unknown,
            },
            "!" => match self.test(inner, st) {
                Val::Int(range) if range.lo > 0 || range.hi < 0 => Val::Int(Range::single(0)),
                Val::Int(range) if range.value() == Some(0) => Val::Int(Range::single(1)),
                _ => Val::Int(Range::bound(0, 1)),
            },
            "+" => self.eval(inner, st),
            _ => {
                self.eval(inner, st);
                Val::Unknown
            }
        }
    }

    fn binary(&mut self, op: &str, l: &Expr, r: &Expr, ty: TypeId, at: Pos, st: &mut State) -> Val {
        match op {
            "=" => {
                let value = self.eval(r, st);
                self.store(l, value.clone(), st);
                value
            }
            "&&" | "||" => {
                self.chain(op, l, r, at, st);
                self.test(l, st);
                // The right side runs only where the left one does not settle it.
                let mut rest = self.narrow(l, st, op == "&&");
                self.test(r, &mut rest);
                let settled = self.narrow(l, st, op != "&&");
                *st = join(rest, settled);
                Val::Int(Range::bound(0, 1))
            }
            "," => {
                self.eval(l, st);
                self.eval(r, st)
            }
            "<" | "<=" | ">" | ">=" | "==" | "!=" => {
                let a = self.eval(l, st);
                let b = self.eval(r, st);
                if op == "==" || op == "!=" {
                    let var = match (is_null(l), is_null(r)) {
                        (false, true) => self.pointer_read(l),
                        (true, false) => self.pointer_read(r),
                        _ => None,
                    };
                    if let Some(var) = var {
                        self.late_test(var, at, st);
                    }
                }
                if let (Val::Int(a), Val::Int(b)) = (&a, &b) {
                    let (a, b) = (a.clone(), b.clone());
                    let (yes, no) = match op {
                        "<" => (a.hi < b.lo, a.lo >= b.hi),
                        "<=" => (a.hi <= b.lo, a.lo > b.hi),
                        ">" => (a.lo > b.hi, a.hi <= b.lo),
                        ">=" => (a.lo >= b.hi, a.hi < b.lo),
                        "==" => (a.value().is_some() && a.value() == b.value(), a.hi < b.lo || a.lo > b.hi),
                        _ => (a.hi < b.lo || a.lo > b.hi, a.value().is_some() && a.value() == b.value()),
                    };
                    if yes || no {
                        self.settled(op, l, r, &a, &b, yes, at, st);
                    }
                    if yes {
                        return Val::Int(Range::single(1));
                    }
                    if no {
                        return Val::Int(Range::single(0));
                    }
                }
                Val::Int(Range::bound(0, 1))
            }
            _ if op.ends_with('=') => {
                // `x += n` and the like: the old value, the operation, the store.
                let old = self.read(l, st);
                let amount = self.eval(r, st);
                let value = self.combine(&op[..op.len() - 1], &old, &amount, l.ty(), at, Some((l, r)));
                self.store(l, value.clone(), st);
                value
            }
            _ => {
                let a = self.eval(l, st);
                let b = self.eval(r, st);
                self.combine(op, &a, &b, ty, at, Some((l, r)))
            }
        }
    }

    /// What an lvalue holds, for an operation that reads it and writes it back.
    fn read(&mut self, place: &Expr, st: &mut State) -> Val {
        match place {
            Expr::Ref { decl, .. } if self.is_tracked(*decl) => st.get(*decl),
            Expr::Ref { .. } => Val::Unknown,
            other => {
                self.eval(other, st);
                Val::Unknown
            }
        }
    }

    fn store(&mut self, place: &Expr, value: Val, st: &mut State) {
        match place {
            Expr::Ref { decl, .. } => {
                if self.is_tracked(*decl) {
                    st.assign(*decl, value);
                }
            }
            other => {
                self.eval(other, st);
            }
        }
    }

    /// What is known of a variable, for a message: "at most 4", "between 1 and 7".
    fn bounds(&self, var: DeclId, range: &Range) -> String {
        let (min, max) = self.f.int_range(self.f.decls[var].ty).unwrap_or((i128::MIN, i128::MAX));
        match (range.lo > min, range.hi < max) {
            _ if range.lo == range.hi => format!("equal to {}", range.lo),
            (true, true) => format!("between {} and {}", range.lo, range.hi),
            (true, false) => format!("at least {}", range.lo),
            _ => format!("at most {}", range.hi),
        }
    }

    /// A comparison of a variable with a number went the one way it could go, because
    /// of what a condition before it left of the variable.
    #[allow(clippy::too_many_arguments)]
    fn settled(&mut self, op: &str, l: &Expr, r: &Expr, a: &Range, b: &Range, truth: bool, at: Pos, st: &State) {
        if self.f.template || at.in_macro || l.from_macro() || r.from_macro() || sized(l) || sized(r) {
            return;
        }
        for (side, range, other) in [(l, a, b), (r, b, a)] {
            let (Some(line), Some(_), None) = (range.tested, other.value(), other.tested) else { continue };
            let Some(var) = self.narrow_var(side, st) else { continue };
            let name = &self.f.decls[var].name;
            let shown = match (self.show(l), self.show(r)) {
                (Some(l), Some(r)) => format!("'{l} {op} {r}'"),
                _ => "this comparison".to_string(),
            };
            let by = if line == at.line { "the condition before it".to_string() } else { format!("the condition at line {line}") };
            let message = format!("{shown} is {} here: {by} leaves '{name}' {}", if truth { "always true" } else { "never true" }, self.bounds(var, range));
            let notes = if line == at.line { Vec::new() } else { vec![Note { line, text: format!("after this, '{name}' is {}", self.bounds(var, range)) }] };
            self.report("abyss.condition-known", if truth { "note" } else { "warning" }, at, message, notes);
            return;
        }
    }

    /// `a && b && c`, `a || b || c`: a part that the others settle. In an `&&` a part
    /// is evaluated where the ones before it hold, and matters where the ones after
    /// it hold as well; in an `||`, where the others do not.
    fn chain(&mut self, op: &str, l: &Expr, r: &Expr, at: Pos, st: &State) {
        if !self.chains.insert((at.line, at.col)) || self.f.template || st.dead {
            return;
        }
        fn parts<'e>(e: &'e Expr, op: &str, out: &mut Vec<&'e Expr>, seen: &mut HashSet<(u32, u32)>) {
            match e {
                Expr::Binary { op: inner, l, r, pos, .. } if inner == op => {
                    seen.insert((pos.line, pos.col));
                    parts(l, op, out, seen);
                    parts(r, op, out, seen);
                }
                other => out.push(other),
            }
        }
        let mut all = Vec::new();
        parts(l, op, &mut all, &mut self.chains);
        parts(r, op, &mut all, &mut self.chains);
        if all.len() > 8 || all.iter().any(|part| !part.pure(self.f) || part.from_macro() || sized(part)) {
            return;
        }
        let holds = op == "&&";
        // A variable nothing is known of still has the range of its type: what that
        // settles is not settled by the rest of the condition.
        let mut st = st.clone();
        for part in &all {
            scan_expr(part, Mention::Other, &mut |e, _| {
                if let Expr::Ref { decl, .. } = e {
                    if let (true, Val::Unknown, Some((min, max))) = (self.is_tracked(*decl), st.get(*decl), self.f.int_range(self.f.decls[*decl].ty)) {
                        st.set(*decl, Val::Int(Range { exact: false, ..Range::bound(min, max) }));
                    }
                }
            });
        }
        let st = &st;
        for (i, part) in all.iter().enumerate() {
            // What is settled without the others is not settled by them.
            if self.truth(part, st).is_some() {
                continue;
            }
            let mut with_others = st.clone();
            for (j, other) in all.iter().enumerate() {
                if j != i {
                    with_others = self.narrow(other, &with_others, holds);
                }
            }
            if with_others.dead {
                continue;
            }
            let Some(value) = self.truth(part, &with_others) else { continue };
            let shown = self.named(part, "a part of it");
            let (severity, message) = match (holds, value) {
                (true, true) => ("note", format!("{shown} adds nothing to this condition: the rest of it says as much")),
                (true, false) => ("warning", format!("this condition is never true: {shown} cannot hold together with the rest of it")),
                (false, false) => ("note", format!("{shown} adds nothing to this condition: where the rest of it is false, it is false too")),
                (false, true) => ("warning", format!("this condition is always true: {shown} holds wherever the rest of it does not")),
            };
            self.report("abyss.condition-known", severity, part.pos(), message, Vec::new());
            // Said once for the whole condition.
            for other in &all {
                self.reported.insert(("abyss.condition-known", other.pos().line, other.pos().col));
            }
            return;
        }
    }

    /// Whether a condition is known to hold, or known not to, in a state.
    fn truth(&mut self, cond: &Expr, st: &State) -> Option<bool> {
        let mut probe = st.clone();
        match self.quiet(|flow| flow.eval(cond, &mut probe)) {
            Val::Int(range) if range.value() == Some(0) => Some(false),
            Val::Int(range) if range.lo > 0 || range.hi < 0 => Some(true),
            _ => None,
        }
    }

    /// An lvalue that is only located, neither read nor written: `&p->x`, or `p->name`
    /// where that is an array and its address is what is meant. No memory is reached.
    fn place(&mut self, e: &Expr, st: &mut State) {
        match e {
            Expr::Member { base, arrow: false, .. } => self.place(base, st),
            Expr::Member { base, arrow: true, .. } => {
                self.eval(base, st);
            }
            Expr::Unary { op, e, .. } if op == "*" => {
                self.eval(e, st);
            }
            other => {
                self.eval(other, st);
            }
        }
    }

    /// Evaluate what stands where a condition is expected: a pointer there is a
    /// pointer tested for null.
    fn test(&mut self, cond: &Expr, st: &mut State) -> Val {
        if let (Some(var), false) = (self.pointer_read(cond), st.dead) {
            self.late_test(var, cond.pos(), st);
        }
        self.eval(cond, st)
    }

    /// The pointer variable whose value an expression reads, and nothing more.
    fn pointer_read(&self, e: &Expr) -> Option<DeclId> {
        match e {
            Expr::Cast { kind, e, .. } if kind == "LValueToRValue" => match &**e {
                Expr::Ref { decl, .. } if self.is_tracked(*decl) && matches!(self.f.ty(self.f.decls[*decl].ty), Type::Pointer { .. }) => Some(*decl),
                _ => None,
            },
            _ => None,
        }
    }

    /// Memory is reached through the pointer `place` reads.
    fn reached(&mut self, place: &Expr, at: Pos, st: &mut State) {
        let Some(var) = self.pointer_read(place) else { return };
        if st.dead || at.line == 0 || st.tested.contains(&var) {
            return;
        }
        // Where it points is known, or it comes from an allocation that was not
        // tested, which is reported as that: nothing more to say of either.
        if matches!(st.get(var), Val::Ptr(_)) {
            return;
        }
        st.used.entry(var).or_insert(at.line);
    }

    /// The pointer is tested for null at `at`.
    fn late_test(&mut self, var: DeclId, at: Pos, st: &mut State) {
        let Some(line) = st.used.remove(&var) else { return };
        if at.in_macro {
            return;
        }
        let name = self.f.decls[var].name.clone();
        self.report(
            "abyss.null-test-after-use",
            "warning",
            at,
            format!("'{name}' is tested for null here, after it was used at line {line}: either the test is not needed, or that use can crash"),
            vec![Note { line, text: format!("'{name}' is used here, before it is tested") }],
        );
    }

    /// How many elements a container has when it is made by `init`.
    fn initial_size(&mut self, init: &Expr, st: &State) -> Val {
        let init = match init {
            Expr::Cast { kind, e, .. } if kind == "ConstructorConversion" => &**e,
            other => other,
        };
        let Expr::Construct { args, ty, .. } = init else { return Val::Unknown };
        let string = matches!(self.f.value_ty(*ty), Type::Record { container, .. } if container == "basic_string");
        // After the first argument come the value to fill with and the allocator.
        let record = |e: &Expr| matches!(self.f.value_ty(e.ty()), Type::Record { .. });
        let size = match args.as_slice() {
            [] => Some(0),
            [first, rest @ ..] => match first {
                Expr::Other { what, children, .. } if what == "CXXStdInitializerListExpr" && rest.iter().all(record) => match children.first() {
                    Some(Stmt::Expr(list)) => match self.f.ty(list.ty()) {
                        Type::Array { count: Some(n), .. } => Some(i128::from(*n)),
                        _ => None,
                    },
                    _ => None,
                },
                Expr::Cast { kind, e, .. } if string && kind == "ArrayToPointerDecay" && rest.iter().all(record) => match &**e {
                    Expr::Str { bytes, text: Some(text), .. } if !text.contains('\0') && text.len() as u64 + 1 == *bytes => Some(text.len() as i128),
                    _ => None,
                },
                _ if matches!(self.f.ty(first.ty()), Type::Int { .. }) && rest.len() <= 2 => {
                    let mut probe = st.clone();
                    match self.quiet(|flow| flow.eval(first, &mut probe)) {
                        Val::Int(range) => range.value().filter(|n| *n >= 0),
                        _ => None,
                    }
                }
                _ => None,
            },
        };
        size.map(|n| Val::Size(Range::single(n))).unwrap_or(Val::Unknown)
    }

    /// `c[i]` or `c.at(i)` on a container of the C++ library whose size is known here.
    fn element_of(&mut self, object: &Expr, index: &Expr, value: &Val, at: Pos, throws: bool, st: &State) {
        let Val::Int(range) = value else { return };
        let Type::Record { container, count, .. } = self.f.value_ty(object.ty()) else { return };
        let size = match (container.as_str(), count) {
            ("array", Some(n)) => Range::single(i128::from(*n)),
            _ => match self.container_var(object).map(|var| st.get(var)) {
                Some(Val::Size(size)) => size,
                _ => return,
            },
        };
        // A string has its terminator at [size]; at(size) throws all the same.
        let string = container == "basic_string";
        let end = size.hi + i128::from(string && !throws);
        let bad = if range.lo >= end {
            range.lo
        } else if size.value().is_some() && range.exact && range.hi >= end {
            range.hi
        } else {
            return;
        };
        // An index is unsigned there: a negative one shows as it was written.
        let shown = if bad > i128::from(i64::MAX) { bad - (1i128 << 64) } else { bad };
        let what = self.named(object, "the container");
        let holds = match size.value() {
            Some(1) => format!("has 1 {}", if string { "character" } else { "element" }),
            Some(n) => format!("has {n} {}", if string { "characters" } else { "elements" }),
            None => format!("has at most {} {}", size.hi, if string { "characters" } else { "elements" }),
        };
        let message = if range.lo == range.hi || range.lo >= end {
            format!("index {shown} is outside {what}, which {holds}")
        } else {
            format!("the index reaches {shown}, outside {what}, which {holds}")
        };
        let message = if throws { format!("{message}: at() throws std::out_of_range") } else { message };
        let notes = self.loop_note(range, index);
        self.report("abyss.container-index", "warning", at, message, notes);
    }

    fn combine(&mut self, op: &str, a: &Val, b: &Val, ty: TypeId, at: Pos, sides: Option<(&Expr, &Expr)>) -> Val {
        match (a, b) {
            (Val::Int(x), Val::Int(y)) => self.arithmetic(op, x, y, ty, at, sides),
            (Val::Ptr(p), Val::Int(n)) if op == "+" || op == "-" => {
                let n = if op == "-" { Range { lo: -n.hi, hi: -n.lo, ..n.clone() } } else { n.clone() };
                Val::Ptr(self.moved(p, &n, self.f.element(ty)))
            }
            (Val::Int(n), Val::Ptr(p)) if op == "+" => Val::Ptr(self.moved(p, n, self.f.element(ty))),
            _ => Val::Unknown,
        }
    }

    /// A pointer moved by `count` elements.
    fn moved(&self, p: &Pointer, count: &Range, element: Option<TypeId>) -> Pointer {
        let size = element.and_then(|t| self.f.size_of(t)).map(i128::from);
        let off = match (&p.off, size) {
            (Some(off), Some(size)) => Some(Range {
                lo: off.lo + count.lo * size,
                hi: off.hi + count.hi * size,
                exact: off.exact && count.exact,
                counter: count.counter.or(off.counter),
                tested: None,
            }),
            _ => None,
        };
        Pointer { to: p.to.clone(), off, unchecked: p.unchecked.clone() }
    }

    fn arithmetic(&mut self, op: &str, a: &Range, b: &Range, ty: TypeId, at: Pos, sides: Option<(&Expr, &Expr)>) -> Val {
        let Some((min, max)) = self.f.int_range(ty) else { return Val::Unknown };
        let signed = min < 0;
        let (lo, hi) = match op {
            "+" => (a.lo + b.lo, a.hi + b.hi),
            "-" => (a.lo - b.hi, a.hi - b.lo),
            "*" => {
                let products = [a.lo * b.lo, a.lo * b.hi, a.hi * b.lo, a.hi * b.hi];
                (products.into_iter().min().unwrap_or(0), products.into_iter().max().unwrap_or(0))
            }
            "/" | "%" => match (a.value(), b.value()) {
                (Some(x), Some(y)) if y != 0 => {
                    // As C divides: towards zero.
                    let q = if op == "/" { x / y } else { x % y };
                    (q, q)
                }
                (_, Some(y)) if y > 0 && a.lo >= 0 && op == "/" => (a.lo / y, a.hi / y),
                (_, Some(y)) if y > 0 && a.lo >= 0 => (0, (y - 1).min(a.hi)),
                _ => return Val::Unknown,
            },
            "<<" | ">>" | "&" | "|" | "^" => match (a.value(), b.value()) {
                (Some(x), Some(y)) if (0..64).contains(&y) && x >= 0 => {
                    let v = match op {
                        "<<" => x << y,
                        ">>" => x >> y,
                        "&" => x & y,
                        "|" => x | y,
                        _ => x ^ y,
                    };
                    // A shift past the sign bit is what many programs do on purpose.
                    if v < min || v > max {
                        return Val::Unknown;
                    }
                    (v, v)
                }
                (_, Some(mask)) if op == "&" && mask >= 0 => (0, mask),
                _ => return Val::Unknown,
            },
            _ => return Val::Unknown,
        };
        let single = a.value().is_some() && b.value().is_some();
        if lo < min || hi > max {
            if signed && single && matches!(op, "+" | "-" | "*") {
                let (x, y) = (a.lo, b.lo);
                let shown = match sides {
                    Some((l, r)) => match (self.show(l), self.show(r)) {
                        (Some(l), Some(r)) if l != x.to_string() || r != y.to_string() => format!(" ('{l} {op} {r}')"),
                        _ => String::new(),
                    },
                    None => String::new(),
                };
                self.report(
                    "abyss.int-overflow",
                    "warning",
                    at,
                    format!("{x} {op} {y}{shown} is {lo}, which does not fit in '{}': its range ends at {}", self.f.type_name(ty), if lo < min { min } else { max }),
                    Vec::new(),
                );
                return Val::Unknown;
            }
            if !signed && single {
                let span = max - min + 1;
                return Val::Int(Range::single(lo.rem_euclid(span)));
            }
            return Val::Unknown;
        }
        // The ends of the result are taken when those of both sides are, by the same
        // cases: adding or taking away a constant keeps that, a product of two ranges
        // need not.
        let keeps = match op {
            "+" | "-" => b.value().is_some() || a.value().is_some(),
            "*" => b.value().is_some_and(|v| v != 0) || a.value().is_some_and(|v| v != 0),
            _ => single,
        };
        Val::Int(Range { lo, hi, exact: a.exact && b.exact && keeps, counter: if keeps { a.counter.or(b.counter) } else { None }, tested: None })
    }

    /// `base[index]`: the check against the array it names, and against what the
    /// pointer is known to point into. Returns the address of the element.
    fn subscript(&mut self, base: &Expr, index: &Expr, element: TypeId, at: Pos, address_only: bool, st: &mut State) -> Val {
        let pointer = self.eval(base, st);
        let value = self.eval(index, st);
        if st.dead {
            return Val::Unknown;
        }
        let Val::Int(range) = &value else {
            if !address_only && !matches!(strip_pointer_casts(base), Expr::Cast { kind, .. } if kind == "ArrayToPointerDecay") {
                self.reached(base, at, st);
            }
            if let (Val::Ptr(p), false) = (&pointer, address_only) {
                self.used(base, &Pointer { off: None, ..p.clone() }, None, at, st);
            }
            return Val::Ptr(Pointer::unknown());
        };
        // An array by its type: a variable, a member, a row of a table.
        let array = match strip_pointer_casts(base) {
            Expr::Cast { kind, e, .. } if kind == "ArrayToPointerDecay" => Some(&**e),
            _ => None,
        };
        let mut checked = false;
        if let Some(array) = array {
            let count = match self.f.ty(array.ty()) {
                Type::Array { count: Some(n), .. } => Some(i128::from(*n)),
                _ => None,
            };
            // The last member of a struct with one element or none stands for as many
            // as were allocated after it.
            let open_ended = matches!(array, Expr::Member { last: true, .. }) && count.is_some_and(|n| n <= 1);
            if let (Some(count), false) = (count, open_ended) {
                checked = true;
                // One past the end is a valid address, and only an address.
                let limit = if address_only { count + 1 } else { count };
                let bad = if range.hi < 0 || range.lo >= limit {
                    Some(if range.lo == range.hi { range.lo } else if range.hi < 0 { range.hi } else { range.lo })
                } else if range.exact && range.hi >= limit {
                    Some(range.hi)
                } else if range.exact && range.lo < 0 {
                    Some(range.lo)
                } else {
                    None
                };
                if let Some(bad) = bad {
                    let what = self.named(array, "the array");
                    let all = range.lo >= limit || range.hi < 0;
                    let message = if range.lo == range.hi {
                        format!("index {bad} is outside {what}, which has {count} element{}", if count == 1 { "" } else { "s" })
                    } else if all {
                        format!(
                            "the index is {} here, outside {what}, which has {count} element{}",
                            if range.hi < 0 { format!("at most {}", range.hi) } else { format!("at least {}", range.lo) },
                            if count == 1 { "" } else { "s" }
                        )
                    } else {
                        format!("the index reaches {bad}, outside {what}, which has {count} element{}", if count == 1 { "" } else { "s" })
                    };
                    let notes = self.loop_note(range, index);
                    self.report("abyss.array-index", "warning", at, message, notes);
                }
            }
        }
        if !address_only && array.is_none() {
            self.reached(base, at, st);
        }
        let Val::Ptr(p) = pointer else { return Val::Ptr(Pointer::unknown()) };
        let moved = self.moved(&p, range, Some(element));
        if !address_only {
            let bytes = self.f.size_of(element);
            let quiet = Pointer { off: if checked { None } else { moved.off.clone() }, ..moved.clone() };
            self.used_at(base, Some(index), &quiet, bytes, at, st);
        }
        Val::Ptr(moved)
    }

    /// Memory is read or written through `p`: `bytes` of it, where `p` points.
    fn used(&mut self, place: &Expr, p: &Pointer, bytes: Option<u64>, at: Pos, st: &mut State) {
        self.used_at(place, None, p, bytes, at, st);
    }

    fn used_at(&mut self, place: &Expr, index: Option<&Expr>, p: &Pointer, bytes: Option<u64>, at: Pos, st: &mut State) {
        if let Some(alloc) = &p.unchecked {
            let what = self.named(place, "the result");
            self.report(
                "abyss.alloc-unchecked",
                "note",
                at,
                format!("{what} is used as it came from {}, which returns null when there is no memory", alloc.what),
                vec![Note { line: alloc.line, text: format!("{} is called here, and the result is not tested before it is used", alloc.what) }],
            );
            // Said once: after this use the program has either stopped or has its memory.
            if let Some(var) = self.pointer_var(place) {
                if let Val::Ptr(mut known) = st.get(var) {
                    known.unchecked = None;
                    st.set(var, Val::Ptr(known));
                }
            }
        }
        let (Some(off), Some(bytes)) = (&p.off, bytes) else { return };
        let bytes = i128::from(bytes);
        let (size, what, notes) = match &p.to {
            Target::Object { decl, bytes } => (i128::from(*bytes), format!("'{}'", self.f.decls[*decl].name), Vec::new()),
            Target::Block { bytes: Some(size), what, line } => (
                *size,
                format!("the {size} byte{} from {what}", if *size == 1 { "" } else { "s" }),
                vec![Note { line: *line, text: format!("{what} is asked for {size} byte{} here", if *size == 1 { "" } else { "s" }) }],
            ),
            Target::Text { bytes } => (i128::from(*bytes), "the string".to_string(), Vec::new()),
            _ => return,
        };
        let bad = if off.lo + bytes > size || off.hi < 0 {
            Some(if off.hi < 0 { off.hi } else { off.lo })
        } else if off.exact && off.hi + bytes > size {
            Some(off.hi)
        } else if off.exact && off.lo < 0 {
            Some(off.lo)
        } else {
            None
        };
        let Some(bad) = bad else { return };
        let mut notes = notes;
        if let (None, Some((line, early)), Some(moved)) = (index, off.counter, self.show(place)) {
            notes.push(Note { line, text: format!("'{moved}' moves on every pass of this loop{}", if early { ", which may be left before its end" } else { "" }) });
        }
        if let Some(index) = index {
            notes.extend(self.loop_note(off, index).into_iter().map(|mut note| {
                note.text = match off.counter {
                    Some((_, early)) => format!(
                        "{} is a counter of this loop{}",
                        self.named(index, "the index"),
                        if early { ", which may be left before its end" } else { "" }
                    ),
                    None => note.text,
                };
                note
            }));
        }
        let where_ = match (self.show(place), index.map(|i| self.show(i))) {
            (Some(base), Some(Some(index))) => format!("'{base}[{index}]'"),
            (Some(base), None) => format!("the access through '{base}'"),
            _ => "the access".to_string(),
        };
        self.report(
            "abyss.buffer-size",
            "warning",
            at,
            format!(
                "{where_} is {bytes} byte{} at offset {bad}, outside {what}{}",
                if bytes == 1 { "" } else { "s" },
                if matches!(p.to, Target::Object { .. }) { format!(", which is {size} byte{}", if size == 1 { "" } else { "s" }) } else { String::new() }
            ),
            notes,
        );
    }

    // ---- the C library, as far as it says something about memory

    fn library(&mut self, name: &str, args: &[Expr], values: &[Val], at: Pos, st: &mut State) -> Val {
        let name = name.strip_prefix("__builtin_").unwrap_or(name);
        let size = |i: usize| match values.get(i) {
            Some(Val::Int(range)) => Some(range.clone()),
            _ => None,
        };
        let block = |bytes: Option<i128>, what: &str, fails: bool| {
            Val::Ptr(Pointer {
                to: Target::Block { bytes, what: what.to_string(), line: at.line },
                off: Some(Range::single(0)),
                unchecked: fails.then(|| Unchecked { what: what.to_string(), line: at.line }),
            })
        };
        match name {
            "malloc" | "valloc" => block(size(0).and_then(|r| r.value()), name, true),
            "alloca" => block(size(0).and_then(|r| r.value()), name, false),
            "calloc" => block(size(0).and_then(|r| r.value()).zip(size(1).and_then(|r| r.value())).map(|(n, each)| n * each), name, true),
            "realloc" => block(size(1).and_then(|r| r.value()), name, true),
            "aligned_alloc" => block(size(1).and_then(|r| r.value()), name, true),
            "strdup" | "strndup" => block(None, name, true),
            // (destination, bytes written or read there)
            "memset" | "memcpy" | "memmove" | "mempcpy" | "strncpy" | "stpncpy" | "bzero" | "memcmp" | "memchr" | "strlcpy" => {
                let count = if name == "bzero" { size(1) } else { size(2) };
                self.filled(name, nth(args, values, 0), count.clone(), at, st);
                if matches!(name, "memcpy" | "memmove" | "mempcpy" | "memcmp") {
                    self.filled(name, nth(args, values, 1), count, at, st);
                }
                Val::Unknown
            }
            "snprintf" | "vsnprintf" | "fgets" => {
                self.filled(name, nth(args, values, 0), size(1), at, st);
                Val::Unknown
            }
            "read" | "pread" | "recv" | "write" | "send" => {
                self.filled(name, nth(args, values, 1), size(2), at, st);
                Val::Unknown
            }
            "fread" | "fwrite" => {
                let total = match (size(1).and_then(|r| r.value()), size(2)) {
                    (Some(each), Some(count)) => Some(Range { lo: count.lo * each, hi: count.hi * each, ..count }),
                    _ => None,
                };
                self.filled(name, nth(args, values, 0), total, at, st);
                Val::Unknown
            }
            "strcpy" | "stpcpy" | "strcat" => {
                // What is copied is known when it is written out in the call.
                let copied = match args.get(1).map(strip_pointer_casts) {
                    Some(Expr::Cast { e, .. }) => match &**e {
                        Expr::Str { bytes, .. } => Some(Range::single(i128::from(*bytes))),
                        _ => None,
                    },
                    _ => None,
                };
                self.filled(name, nth(args, values, 0), copied, at, st);
                self.filled(name, nth(args, values, 1), None, at, st);
                Val::Unknown
            }
            "strlen" | "puts" | "fputs" | "atoi" | "atol" | "strchr" | "strrchr" | "strcmp" | "strncmp" | "free" => {
                if name != "free" {
                    self.filled(name, nth(args, values, 0), None, at, st);
                }
                Val::Unknown
            }
            _ => Val::Unknown,
        }
    }

    /// A library function reads or writes `count` bytes where argument `which` points.
    fn filled(&mut self, name: &str, arg: Option<(&Expr, &Val)>, count: Option<Range>, at: Pos, st: &mut State) {
        let Some((arg, value)) = arg else { return };
        let Val::Ptr(p) = value else {
            self.capacity(name, arg, None, count, at);
            return;
        };
        // The allocation is used whatever the count is.
        self.used(strip_pointer_casts(arg), &Pointer { off: None, ..p.clone() }, None, arg.pos(), st);
        self.capacity(name, arg, Some(p), count, at);
    }

    fn capacity(&mut self, name: &str, arg: &Expr, p: Option<&Pointer>, count: Option<Range>, at: Pos) {
        let Some(count) = count else { return };
        // An array by its type holds what its type says, wherever it is.
        let typed = match strip_pointer_casts(arg) {
            Expr::Cast { kind, e, .. } if kind == "ArrayToPointerDecay" => match &**e {
                Expr::Member { last: true, .. } | Expr::Str { .. } => None,
                array => self.f.size_of(array.ty()).map(|bytes| (i128::from(bytes), self.named(array, "the array"), Vec::new())),
            },
            _ => None,
        };
        let known = typed.or_else(|| {
            let p = p?;
            let start = p.off.as_ref()?.value()?;
            match &p.to {
                Target::Object { decl, bytes } => Some((i128::from(*bytes) - start, format!("'{}'", self.f.decls[*decl].name), Vec::new())),
                Target::Block { bytes: Some(size), what, line } => Some((
                    *size - start,
                    self.named(strip_pointer_casts(arg), "the block"),
                    vec![Note { line: *line, text: format!("{what} is asked for {size} byte{} here", if *size == 1 { "" } else { "s" }) }],
                )),
                _ => None,
            }
        });
        let Some((room, what, notes)) = known else { return };
        let most = if count.lo > room {
            count.lo
        } else if count.exact && count.hi > room {
            count.hi
        } else {
            return;
        };
        self.report(
            "abyss.buffer-size",
            "warning",
            at,
            format!("{name} is given {most} byte{} for {what}, which has room for {room}", if most == 1 { "" } else { "s" }),
            notes,
        );
    }
}

fn flip(op: &str) -> Option<&'static str> {
    Some(match op {
        "<" => ">",
        "<=" => ">=",
        ">" => "<",
        ">=" => "<=",
        "==" => "==",
        "!=" => "!=",
        _ => return None,
    })
}

fn negate(op: &str) -> &'static str {
    match op {
        "<" => ">=",
        "<=" => ">",
        ">" => "<=",
        ">=" => "<",
        "==" => "!=",
        _ => "==",
    }
}

/// A condition under what only makes a truth value of it.
fn strip_tests(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { kind, e, .. } if matches!(kind.as_str(), "IntegralToBoolean" | "PointerToBoolean" | "NoOp") => strip_tests(e),
        // `__builtin_expect(cond, 1)` is `cond`, widened to a long.
        Expr::Call { name: Some(name), args, .. } if name == "__builtin_expect" && !args.is_empty() => match &args[0] {
            Expr::Cast { kind, e, .. } if kind == "IntegralCast" => strip_tests(e),
            other => strip_tests(other),
        },
        other => other,
    }
}

/// True when the value of the expression comes from a variable: it is not a number
/// the source writes out.
fn reads_a_variable(e: &Expr) -> bool {
    let mut found = false;
    scan_expr(e, Mention::Other, &mut |e, how| found |= how == Mention::Read && matches!(e, Expr::Ref { .. }));
    found
}

/// True when the expression has a `sizeof` in it: what it compares with is another
/// number on another machine.
fn sized(e: &Expr) -> bool {
    let mut found = false;
    scan_expr(e, Mention::Other, &mut |e, _| found |= matches!(e, Expr::SizeOf { .. }));
    found
}

/// A null pointer as the source writes one: `NULL`, `nullptr`, `0` where a pointer is meant.
fn is_null(e: &Expr) -> bool {
    match e {
        Expr::Null { .. } => true,
        Expr::Cast { kind, e, .. } => kind == "NullToPointer" || (matches!(kind.as_str(), "BitCast" | "NoOp") && is_null(e)),
        _ => false,
    }
}

/// An argument of a call with what it was evaluated to.
fn nth<'x>(args: &'x [Expr], values: &'x [Val], which: usize) -> Option<(&'x Expr, &'x Val)> {
    args.get(which).zip(values.get(which))
}

/// True when any variable of `vars` is mentioned in the expression.
fn mentions_any(e: &Expr, vars: &HashSet<DeclId>) -> bool {
    let mut found = false;
    scan_expr(e, Mention::Other, &mut |e, _| {
        if let Expr::Ref { decl, .. } = e {
            found |= vars.contains(decl);
        }
    });
    found
}

/// True when a statement has a label in it: a place a jump can come to.
fn has_label(s: &Stmt) -> bool {
    let mut found = false;
    each_stmt(s, &mut |s| found |= matches!(s, Stmt::Label { .. }));
    found
}

/// Call `visit` for every expression in `e` that is evaluated whenever `e` is: not
/// what is behind `&&`, `||` or `?:`.
pub(crate) fn always_in<'e>(e: &'e Expr, visit: &mut dyn FnMut(&'e Expr)) {
    visit(e);
    match e {
        Expr::Cond { cond, .. } => always_in(cond, visit),
        Expr::Binary { op, l, .. } if op == "&&" || op == "||" => always_in(l, visit),
        Expr::Other { .. } => {}
        other => other.children().into_iter().for_each(|c| always_in(c, visit)),
    }
}

/// True when the body has a `continue` of its own loop.
pub(crate) fn has_continue(body: &Stmt) -> bool {
    match body {
        Stmt::Continue { .. } => true,
        Stmt::Block { body, .. } | Stmt::Other { children: body, .. } => body.iter().any(has_continue),
        Stmt::If { then, other, .. } => has_continue(then) || other.as_ref().is_some_and(|o| has_continue(o)),
        Stmt::Switch { body, .. } | Stmt::Case { body, .. } | Stmt::Default { body, .. } | Stmt::Label { body, .. } => has_continue(body),
        _ => false,
    }
}

fn strip_int_casts(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { kind, e, .. } if matches!(kind.as_str(), "IntegralCast" | "NoOp") => strip_int_casts(e),
        other => other,
    }
}

/// A pointer under conversions to other pointer types.
pub(crate) fn strip_pointer_casts(e: &Expr) -> &Expr {
    match e {
        Expr::Cast { kind, e, .. } if matches!(kind.as_str(), "NoOp" | "BitCast") => strip_pointer_casts(e),
        other => other,
    }
}

/// How an expression mentions a variable.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Mention {
    /// Its value is read.
    Read,
    /// It is assigned to, incremented or decremented by name, or a member function
    /// that may change it is called on it.
    Write,
    /// It is used as it is and left as it is: a member function that changes nothing is
    /// called on it, it is subscripted, or it is handed over as a constant.
    Whole,
    /// Anything else: its address, a reference to it, a part of it.
    Other,
}

/// Member functions of the containers that leave the number of elements alone, and
/// give nothing through which it could be changed.
pub(crate) fn keeps_size(method: &str) -> bool {
    matches!(
        method,
        "size" | "length" | "empty" | "at" | "front" | "back" | "data" | "c_str" | "begin" | "end" | "cbegin" | "cend" | "rbegin" | "rend"
            | "crbegin" | "crend" | "capacity" | "max_size" | "reserve" | "shrink_to_fit" | "find" | "rfind" | "find_first_of"
            | "find_last_of" | "find_first_not_of" | "find_last_not_of" | "compare" | "substr" | "starts_with" | "ends_with"
            | "contains" | "get_allocator" | "copy"
    )
}

/// True for an overloaded operator that changes its first operand: `=`, `+=`, `++`.
pub(crate) fn operator_assigns(op: &str) -> bool {
    op == "=" || op == "++" || op == "--" || (op.ends_with('=') && !matches!(op, "==" | "!=" | "<=" | ">="))
}

/// Call `visit` for every expression in `e`, saying how each is used.
pub(crate) fn scan_expr(e: &Expr, how: Mention, visit: &mut dyn FnMut(&Expr, Mention)) {
    visit(e, how);
    match e {
        Expr::Cast { kind, explicit, e, .. } => scan_expr(
            e,
            match kind.as_str() {
                "LValueToRValue" => Mention::Read,
                // A view of it as a constant: as the object of a call it is what the
                // call makes of it, and anywhere else it stays as it is.
                "NoOp" if !explicit && how == Mention::Write => Mention::Write,
                "NoOp" if !explicit => Mention::Whole,
                _ => Mention::Other,
            },
            visit,
        ),
        Expr::MemberCall { method, object, args, .. } => {
            if let Some(object) = object {
                scan_expr(object, if keeps_size(method) { Mention::Whole } else { Mention::Write }, visit);
            }
            for a in args {
                scan_expr(a, Mention::Other, visit);
            }
        }
        Expr::OpCall { op, args, .. } => {
            for (i, a) in args.iter().enumerate() {
                let how = match i {
                    0 if operator_assigns(op) => Mention::Write,
                    0 if op == "[]" => Mention::Whole,
                    _ => Mention::Other,
                };
                scan_expr(a, how, visit);
            }
        }
        Expr::Unary { op, e, .. } => scan_expr(e, if op.contains("++") || op.contains("--") { Mention::Write } else { Mention::Other }, visit),
        Expr::Binary { op, l, r, .. } => {
            let assigns = op == "=" || (op.ends_with('=') && !matches!(op.as_str(), "==" | "!=" | "<=" | ">="));
            scan_expr(l, if assigns { Mention::Write } else { Mention::Other }, visit);
            scan_expr(r, Mention::Other, visit);
        }
        Expr::Other { children, .. } => {
            for child in children {
                scan_stmt(child, visit);
            }
        }
        other => {
            for child in other.children() {
                scan_expr(child, Mention::Other, visit);
            }
        }
    }
}

pub(crate) fn scan_stmt(s: &Stmt, visit: &mut dyn FnMut(&Expr, Mention)) {
    match s {
        Stmt::Block { body, .. } => body.iter().for_each(|s| scan_stmt(s, visit)),
        Stmt::Decl { init, .. } => {
            if let Some(init) = init {
                scan_expr(init, Mention::Other, visit);
            }
        }
        Stmt::If { cond, then, other, .. } => {
            scan_expr(cond, Mention::Other, visit);
            scan_stmt(then, visit);
            if let Some(other) = other {
                scan_stmt(other, visit);
            }
        }
        Stmt::While { cond, body, .. } | Stmt::Do { body, cond, .. } | Stmt::Switch { cond, body, .. } => {
            scan_expr(cond, Mention::Other, visit);
            scan_stmt(body, visit);
        }
        Stmt::For { init, cond, inc, body, .. } => {
            if let Some(init) = init {
                scan_stmt(init, visit);
            }
            for e in [cond, inc].into_iter().flatten() {
                scan_expr(e, Mention::Other, visit);
            }
            scan_stmt(body, visit);
        }
        Stmt::Case { lo, hi, body, .. } => {
            for e in [lo, hi].into_iter().flatten() {
                scan_expr(e, Mention::Other, visit);
            }
            scan_stmt(body, visit);
        }
        Stmt::Default { body, .. } | Stmt::Label { body, .. } => scan_stmt(body, visit),
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                scan_expr(value, Mention::Other, visit);
            }
        }
        Stmt::Expr(e) => scan_expr(e, Mention::Other, visit),
        Stmt::Other { children, .. } => children.iter().for_each(|s| scan_stmt(s, visit)),
        Stmt::Break { .. } | Stmt::Continue { .. } | Stmt::Empty { .. } | Stmt::Goto { .. } => {}
    }
}

/// Call `visit` for `s` and every statement in it.
pub(crate) fn each_stmt<'s>(s: &'s Stmt, visit: &mut dyn FnMut(&'s Stmt)) {
    visit(s);
    match s {
        Stmt::Block { body, .. } | Stmt::Other { children: body, .. } => body.iter().for_each(|s| each_stmt(s, visit)),
        Stmt::If { then, other, .. } => {
            each_stmt(then, visit);
            if let Some(other) = other {
                each_stmt(other, visit);
            }
        }
        Stmt::While { body, .. }
        | Stmt::Do { body, .. }
        | Stmt::Switch { body, .. }
        | Stmt::Case { body, .. }
        | Stmt::Default { body, .. }
        | Stmt::Label { body, .. } => each_stmt(body, visit),
        Stmt::For { init, body, .. } => {
            if let Some(init) = init {
                each_stmt(init, visit);
            }
            each_stmt(body, visit);
        }
        _ => {}
    }
}

/// The variables a statement assigns to by name, or declares.
fn assigned(s: &Stmt) -> HashSet<DeclId> {
    let mut out = HashSet::new();
    scan_stmt(s, &mut |e, how| {
        if let (Expr::Ref { decl, .. }, Mention::Write) = (e, how) {
            out.insert(*decl);
        }
    });
    declared(s, &mut out);
    out
}

fn assigned_in_expr(e: &Expr) -> HashSet<DeclId> {
    let mut out = HashSet::new();
    scan_expr(e, Mention::Other, &mut |e, how| {
        if let (Expr::Ref { decl, .. }, Mention::Write) = (e, how) {
            out.insert(*decl);
        }
    });
    out
}

fn declared(s: &Stmt, out: &mut HashSet<DeclId>) {
    match s {
        Stmt::Decl { decl, .. } => {
            out.insert(*decl);
        }
        Stmt::Block { body, .. } | Stmt::Other { children: body, .. } => body.iter().for_each(|s| declared(s, out)),
        Stmt::If { then, other, .. } => {
            declared(then, out);
            if let Some(other) = other {
                declared(other, out);
            }
        }
        Stmt::While { body, .. }
        | Stmt::Do { body, .. }
        | Stmt::Switch { body, .. }
        | Stmt::Case { body, .. }
        | Stmt::Default { body, .. }
        | Stmt::Label { body, .. } => declared(body, out),
        Stmt::For { init, body, .. } => {
            if let Some(init) = init {
                declared(init, out);
            }
            declared(body, out);
        }
        _ => {}
    }
}

/// True when a loop's body can end the loop other than by its condition: a `break` of
/// this loop, a `return`, a `goto`, a call that does not come back.
pub(crate) fn leaves_early(body: &Stmt) -> bool {
    fn walk(s: &Stmt, own_break: bool) -> bool {
        match s {
            Stmt::Break { .. } => own_break,
            Stmt::Return { .. } | Stmt::Goto { .. } => true,
            Stmt::Block { body, .. } | Stmt::Other { children: body, .. } => body.iter().any(|s| walk(s, own_break)),
            Stmt::If { then, other, cond, .. } => walk(then, own_break) || other.as_ref().is_some_and(|o| walk(o, own_break)) || stops(cond),
            // A `break` in an inner loop or switch leaves that one.
            Stmt::While { body, cond, .. } | Stmt::Do { body, cond, .. } | Stmt::Switch { body, cond, .. } => walk(body, false) || stops(cond),
            Stmt::For { body, .. } => walk(body, false),
            Stmt::Case { body, .. } | Stmt::Default { body, .. } | Stmt::Label { body, .. } => walk(body, own_break),
            Stmt::Expr(e) => stops(e),
            Stmt::Decl { init, .. } => init.as_ref().is_some_and(stops),
            _ => false,
        }
    }
    fn stops(e: &Expr) -> bool {
        let mut found = false;
        scan_expr(e, Mention::Other, &mut |e, _| {
            found |= matches!(e, Expr::Call { noreturn: true, .. }) || matches!(e, Expr::Other { what, .. } if what == "CXXThrowExpr");
        });
        found
    }
    walk(body, true)
}
