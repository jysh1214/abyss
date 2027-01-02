//! Pseudo-C printer: naming, typing, memory-access recovery (`p->field`, `a[i]`) and
//! cast placement.
//!
//! Every printed expression carries its C type (width and signedness) next to the
//! width the IR computed at, so extensions are written only where C's implicit
//! conversions would not already do the same thing.

use crate::ast::*;
use crate::calls::RetInfo;
use crate::dbg::DbgVars;
use crate::ir::*;
use crate::lift::{abi, loc_name, place_name, slot_name_of};
use crate::outssa::{Lowered, NO_HINT};
use crate::types::*;
use crate::{Arch, Context, LineMap, Options};
use std::collections::{BTreeMap, HashMap, HashSet};

pub(crate) const HINT_SUB: u32 = 0x4000_0000;
pub(crate) const HINT_SLOT: u32 = 0x8000_0000;

/// Part of a debug-info stack variable that lives in its own promoted slot.
#[derive(Debug, Clone)]
pub(crate) struct SubObj {
    pub var: usize,
    pub delta: u64,
    pub size: u64,
}

pub(crate) struct PrintInput<'a> {
    pub arch: Arch,
    pub f: &'a Func,
    pub low: &'a Lowered,
    pub body: &'a [Node],
    pub info: Option<&'a FunctionInfo>,
    pub types: &'a TypeTable,
    pub ctx: &'a dyn Context,
    pub opts: &'a Options,
    pub dbg: Option<&'a DbgVars>,
    pub subs: &'a [SubObj],
    pub ret: RetInfo,
    pub func_addr: u64,
    pub label_addrs: &'a [u64],
}

pub(crate) struct Printed {
    pub text: String,
    pub lines: Vec<LineMap>,
    pub gotos: usize,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum VarKind {
    Param(usize),
    Local,
    /// Raw register content (never declared).
    Reg,
    /// Piece of a declared aggregate (`a.x`): the aggregate is declared instead.
    Sub(usize),
}

#[derive(Clone, Debug)]
struct VarOut {
    name: String,
    ty: Ty,
    dty: Option<TypeId>,
    /// RISC-V: the vector type of the variable's values, where they have one.
    vty: Option<crate::rvvty::RvvTy>,
    signed: bool,
    kind: VarKind,
    used: bool,
    assigned: bool,
    /// How often the variable is read, and how many of those reads do nothing but
    /// copy it somewhere (`var_8 = rbp;`).
    reads: u32,
    copies: u32,
}

/// A printed expression.
#[derive(Clone, Debug)]
struct P {
    s: String,
    prec: u8,
    /// Width and signedness of the C expression's type.
    w: u32,
    sg: bool,
    /// The C value has meaningless bits above the IR width.
    junk: bool,
    /// Integer literal (adapts to either signedness).
    lit: bool,
    dty: Option<TypeId>,
    /// Operand text when the expression is itself an integer cast.
    cast_of: Option<String>,
}

impl P {
    fn new(s: String, prec: u8, w: u32, sg: bool) -> P {
        P {
            s,
            prec,
            w,
            sg,
            junk: false,
            lit: false,
            dty: None,
            cast_of: None,
        }
    }
    fn paren(&self, min: u8) -> String {
        if self.prec < min {
            format!("({})", self.s)
        } else {
            self.s.clone()
        }
    }
}

fn mty(bits: u32, signed: bool) -> &'static str {
    match (bits, signed) {
        (1, _) => "bool",
        (8, true) => "char",
        (8, false) => "unsigned char",
        (16, true) => "short",
        (16, false) => "unsigned short",
        (32, true) => "int",
        (32, false) => "unsigned int",
        (_, true) => "long",
        (_, false) => "unsigned long",
    }
}

/// `1.5`, `-2.0f`, `1e-5`: a number, not a name like `NAN`.
fn is_float_literal(s: &str) -> bool {
    let t = s.strip_prefix('-').unwrap_or(s);
    let t = t
        .strip_suffix("bf16")
        .or_else(|| t.strip_suffix("f16"))
        .or_else(|| t.strip_suffix('f'))
        .unwrap_or(t);
    t.starts_with(|c: char| c.is_ascii_digit())
        && t.contains(['.', 'e'])
        && t.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | '-' | '+'))
}

fn ty_name(ty: Ty, signed: bool) -> &'static str {
    match ty {
        Ty::F16 => "_Float16",
        Ty::BF16 => "__bf16",
        Ty::F32 => "float",
        Ty::F64 => "double",
        Ty::F80 => "long double",
        Ty::Vec => "__m128",
        Ty::V256 => "__m256",
        Ty::V512 => "__m512",
        Ty::VScal => "__vec",
        Ty::Flags => "__flags",
        Ty::Void => "void",
        t => mty(t.bits(), signed),
    }
}

struct StackObj {
    name: String,
    elem: Ty,
    array: bool,
    used: bool,
}

/// Linear decomposition of an address expression.
#[derive(Default)]
struct ELin<'e> {
    c: i64,
    stack: Option<i64>,
    /// RISC-V: the lengths of a vector register on top of the stack offset.
    vk: i64,
    addr: bool,
    terms: Vec<(&'e Expr, i64)>,
}

fn elin<'e>(e: &'e Expr, k: i64, l: &mut ELin<'e>, depth: u32) {
    let push = |l: &mut ELin<'e>, e: &'e Expr, k: i64| {
        if let Some(t) = l.terms.iter_mut().find(|t| t.0 == e) {
            t.1 = t.1.wrapping_add(k);
        } else {
            l.terms.push((e, k));
        }
    };
    if depth > 10 || e.ty != Ty::I64 {
        push(l, e, k);
        return;
    }
    match e.op {
        Op::Const(c) => l.c = l.c.wrapping_add((c as i64).wrapping_mul(k)),
        Op::Addr(c) => {
            l.c = l.c.wrapping_add((c as i64).wrapping_mul(k));
            if k == 1 {
                l.addr = true;
            }
        }
        Op::StackAddr(o) if k == 1 && l.stack.is_none() => l.stack = Some(o),
        Op::VStackAddr(o, n) if k == 1 && l.stack.is_none() => {
            l.stack = Some(o as i64);
            l.vk = n as i64;
        }
        Op::Add if e.args.len() == 2 => {
            elin(&e.args[0], k, l, depth + 1);
            elin(&e.args[1], k, l, depth + 1);
        }
        Op::Sub if e.args.len() == 2 => {
            elin(&e.args[0], k, l, depth + 1);
            elin(&e.args[1], k.wrapping_neg(), l, depth + 1);
        }
        Op::Mul if e.args.len() == 2 && e.args[1].as_const().is_some() => {
            let c = e.args[1].as_const().unwrap_or(1) as i64;
            elin(&e.args[0], k.wrapping_mul(c), l, depth + 1);
        }
        Op::Shl if e.args.len() == 2 && e.args[1].as_const().map(|c| c < 32).unwrap_or(false) => {
            let c = e.args[1].as_const().unwrap_or(0);
            elin(&e.args[0], k.wrapping_mul(1i64 << c), l, depth + 1);
        }
        _ => push(l, e, k),
    }
}

struct Pr<'a> {
    i: &'a PrintInput<'a>,
    vars: Vec<VarOut>,
    lines: Vec<(String, Vec<u64>)>,
    indent: usize,
    /// Objects in the frame that stay memory, by place: the offset from the entry
    /// stack pointer and (RISC-V) the lengths of a vector register on top.
    objs: BTreeMap<(i64, i64), StackObj>,
    used_dbg_stack: Vec<usize>,
    inline_decl: HashSet<u32>,
    declared: HashSet<u32>,
    /// The next untyped load is being zero-extended: spell it with an unsigned type.
    load_unsigned: bool,
    labels: HashSet<u32>,
    next_tmp: u32,
    warnings: Vec<String>,
}

impl<'a> Pr<'a> {
    fn types(&self) -> &'a TypeTable {
        self.i.types
    }

    // ---------- variables ----------

    fn build_vars(&mut self) {
        let f = self.i.f;
        let low = self.i.low;
        let abi = abi(self.i.arch);
        let nparams = self.i.info.map(|x| x.params.len()).unwrap_or(0);
        // RISC-V without a prototype: what a register that vector arguments arrive in
        // held on entry is a parameter, unless the function is known to take none.
        let vparams = self.i.arch == Arch::Riscv64
            && self.i.info.is_none()
            && self.i.ctx.vector_call_at(self.i.func_addr) != Some(false);
        for (id, members) in low.var_members.iter().enumerate() {
            let ty = low.var_ty[id];
            let mut v = VarOut {
                name: String::new(),
                ty,
                dty: None,
                signed: true,
                kind: VarKind::Local,
                vty: None,
                used: false,
                assigned: false,
                reads: 0,
                copies: 0,
            };
            // Declared parameter?
            let mut param: Option<usize> = None;
            let mut init: Option<u32> = None;
            let mut clob: Option<u32> = None;
            for &m in members {
                match f.op(m) {
                    Op::Param(p) => param = Some(p as usize),
                    Op::Init(l) => init = Some(l),
                    Op::Clobber(l) => clob = Some(l),
                    _ => {}
                }
            }
            // A RISC-V vector: the type its values have, where they agree.
            if ty == Ty::VScal {
                let mut tys = members.iter().filter_map(|m| f.vec_ty.get(m));
                if let Some(first) = tys.next() {
                    if tys.all(|t| t == first) {
                        v.vty = Some(*first);
                    }
                }
            }
            let hint = low.var_hint[id];
            if let (Some(p), Some(info)) = (param, self.i.info) {
                if let Some(pv) = info.params.get(p) {
                    v.name = pv.name.clone();
                    v.dty = pv.ty;
                    v.kind = VarKind::Param(p);
                }
            } else if hint != NO_HINT && hint < HINT_SUB {
                if let Some(d) = self.i.dbg.and_then(|d| d.vars.get(hint as usize)) {
                    v.name = d.name.clone();
                    v.dty = d.ty;
                    // A parameter that lives on the stack from the start.
                    if let (Some(p), Some(_)) = (d.param, init) {
                        v.kind = VarKind::Param(p);
                    }
                }
            } else if hint != NO_HINT && hint < HINT_SLOT {
                if let Some(so) = self.i.subs.get((hint - HINT_SUB) as usize) {
                    if let Some(d) = self.i.dbg.and_then(|d| d.vars.get(so.var)) {
                        let mut path = String::new();
                        let fin = d.ty.and_then(|t| {
                            self.path(t, so.delta, &mut Vec::new(), so.size, &mut path)
                        });
                        if fin.is_some() {
                            v.name = format!("{}{}", d.name, path);
                            v.dty = fin;
                            v.kind = VarKind::Sub(so.var);
                        }
                    }
                }
            }
            if v.name.is_empty() {
                if let Some(l) = init {
                    if let Some(k) = abi.int_args.iter().position(|&r| r == l) {
                        v.name = format!("arg{k}");
                        v.kind = VarKind::Param(nparams + k);
                    } else if is_freg(l) && abi.fp_args.contains(&(l - LOC_FREG))
                    {
                        let k = abi
                            .fp_args
                            .iter()
                            .position(|&r| r == l - LOC_FREG)
                            .unwrap_or(0);
                        v.name = format!("farg{k}");
                        v.kind = VarKind::Param(nparams + 16 + k);
                    } else if vparams && crate::lift_rvv::is_arg_loc(l) {
                        // The first mask argument has a register of its own.
                        let r = (l - LOC_XREG) as usize;
                        if r == 0 {
                            v.name = "vmask".to_string();
                            v.kind = VarKind::Param(nparams + 32);
                        } else {
                            v.name = format!("varg{}", r - 8);
                            v.kind = VarKind::Param(nparams + 33 + (r - 8));
                        }
                    } else if l >= LOC_SLOT {
                        let off = f.slot_of(l).map(|s| s.off).unwrap_or(0);
                        v.name = f.slot_of(l).map(slot_name_of).unwrap_or_default();
                        if off >= abi.cfa_off {
                            v.kind = VarKind::Param(nparams + 64 + (off as usize) / 8);
                        }
                    } else {
                        v.name = loc_name(self.i.arch, f, l);
                        v.kind = VarKind::Reg;
                    }
                } else if let Some(l) = clob {
                    v.name = loc_name(self.i.arch, f, l);
                    v.kind = VarKind::Reg;
                } else if hint != NO_HINT && hint >= HINT_SLOT {
                    let si = (hint - HINT_SLOT) as usize;
                    if let Some(s) = f.slots.get(si) {
                        v.name = slot_name_of(s);
                    }
                }
            }
            // Debug type only when it has the width the machine code uses.
            if let Some(t) = v.dty {
                let sz = self.types().size_of(t, 8);
                let scalar = crate::lift::scalar_of(self.types(), t);
                match scalar {
                    Some((sty, sg)) if sty == ty => v.signed = sg,
                    Some((_, sg)) => {
                        v.signed = sg;
                        v.dty = None;
                    }
                    // A RISC-V vector type is as long as the machine's registers.
                    None if ty == Ty::VScal && crate::rvvty::rvv_type(self.types(), t).is_some() => {}
                    None => {
                        if sz != Some(ty.bytes()) {
                            v.dty = None;
                        }
                    }
                }
            }
            self.vars.push(v);
        }
    }

    /// First pass over the statements: which variables are used, which can be declared
    /// at their first assignment (`first[v]` is true while the list that would declare
    /// `v` is still open), signedness votes, stack objects, goto targets.
    fn scan(
        &mut self,
        nodes: &[Node],
        votes: &mut HashMap<u32, i32>,
        first: &mut HashMap<u32, bool>,
        order: &mut Vec<u32>,
    ) {
        let mut opened: Vec<u32> = Vec::new();
        for n in nodes {
            match &n.s {
                Stmt::Assign(v, e) => {
                    if let Op::Var(src) = e.op {
                        self.vars[src as usize].copies += 1;
                    }
                    self.scan_expr(e, votes, first, order);
                    self.assigned(*v, first, order, &mut opened);
                }
                Stmt::Store(a, v) => {
                    if let Op::Var(src) = v.op {
                        self.vars[src as usize].copies += 1;
                    }
                    self.scan_addr(a, v.ty, votes, first, order);
                    self.scan_expr(v, votes, first, order);
                }
                Stmt::Eval(e) | Stmt::IndJump(e) | Stmt::Return(Some(e)) => {
                    self.scan_expr(e, votes, first, order)
                }
                Stmt::Asm { ins, outs, .. } => {
                    for (_, e) in ins {
                        self.scan_expr(e, votes, first, order);
                    }
                    for (_, v) in outs {
                        self.assigned(*v, first, order, &mut opened);
                    }
                }
                Stmt::If(c, a, b) => {
                    self.scan_expr(c, votes, first, order);
                    self.scan(a, votes, first, order);
                    self.scan(b, votes, first, order);
                }
                Stmt::Loop(b) => self.scan(b, votes, first, order),
                Stmt::While(c, b) => {
                    self.scan_expr(c, votes, first, order);
                    self.scan(b, votes, first, order);
                }
                Stmt::DoWhile(b, c) => {
                    self.scan(b, votes, first, order);
                    self.scan_expr(c, votes, first, order);
                }
                Stmt::DoStep(b, steps, c) => {
                    self.scan(b, votes, first, order);
                    self.scan(steps, votes, first, order);
                    if let Some(c) = c {
                        self.scan_expr(c, votes, first, order);
                    }
                }
                Stmt::For(init, c, step, b) => {
                    // The for statement is a scope of its own for the init variable.
                    let mut inner: Vec<u32> = Vec::new();
                    if let Some(i) = init {
                        if let Stmt::Assign(v, e) = &i.s {
                            self.scan_expr(e, votes, first, order);
                            self.assigned(*v, first, order, &mut inner);
                        }
                    }
                    self.scan_expr(c, votes, first, order);
                    self.scan(b, votes, first, order);
                    if let Some(st) = step {
                        if let Stmt::Assign(v, e) = &st.s {
                            self.scan_expr(e, votes, first, order);
                            self.vars[*v as usize].assigned = true;
                            self.mention(*v, first, order);
                        }
                    }
                    for v in inner {
                        first.insert(v, false);
                    }
                }
                Stmt::Switch(idx, arms) => {
                    self.scan_expr(idx, votes, first, order);
                    for a in arms {
                        self.scan(&a.body, votes, first, order);
                    }
                }
                Stmt::Goto(l) => {
                    self.labels.insert(*l);
                }
                _ => {}
            }
        }
        // Leaving the list: its declarations go out of scope.
        for v in opened {
            first.insert(v, false);
        }
    }

    fn assigned(
        &mut self,
        v: u32,
        first: &mut HashMap<u32, bool>,
        order: &mut Vec<u32>,
        opened: &mut Vec<u32>,
    ) {
        self.vars[v as usize].assigned = true;
        if !first.contains_key(&v) {
            // Never mentioned before: can be declared right here.
            first.insert(v, true);
            opened.push(v);
            self.inline_decl.insert(v);
            if !self.vars[v as usize].used {
                self.vars[v as usize].used = true;
                order.push(v);
            }
        } else {
            self.mention(v, first, order);
        }
    }

    fn mention(&mut self, v: u32, first: &mut HashMap<u32, bool>, order: &mut Vec<u32>) {
        match first.get(&v) {
            Some(true) => {}
            Some(false) => {
                // mentioned outside the scope of its would-be declaration
                self.inline_decl.remove(&v);
            }
            None => {
                // first mention is a read: declared at the top
                first.insert(v, false);
            }
        }
        self.vars[v as usize].reads += 1;
        if !self.vars[v as usize].used {
            self.vars[v as usize].used = true;
            order.push(v);
        }
    }

    fn scan_addr(
        &mut self,
        a: &Expr,
        ty: Ty,
        votes: &mut HashMap<u32, i32>,
        first: &mut HashMap<u32, bool>,
        order: &mut Vec<u32>,
    ) {
        let mut l = ELin::default();
        elin(a, 1, &mut l, 0);
        if let Some(o) = l.stack {
            let off = o.wrapping_add(l.c);
            let is_arr = l.terms.len() == 1 && l.terms[0].1 == ty.bytes() as i64;
            self.touch_obj(off, l.vk, ty, is_arr);
        }
        self.scan_expr_inner(a, votes, first, order, true);
    }

    /// An object in the frame is mentioned: at `off` from the entry stack pointer and
    /// (RISC-V) `vk` lengths of a vector register on top.
    fn touch_obj(&mut self, off: i64, vk: i64, ty: Ty, array: bool) {
        if let Some(d) = self.i.dbg {
            if let Some((var, _)) = d.place_var_at(off, vk, None) {
                if !self.used_dbg_stack.contains(&var) {
                    self.used_dbg_stack.push(var);
                }
                return;
            }
        }
        let e = self.objs.entry((off, vk)).or_insert_with(|| StackObj {
            name: place_name(off, vk),
            elem: ty,
            array: false,
            used: true,
        });
        if e.elem == Ty::Void {
            e.elem = ty;
        }
        e.array |= array;
    }

    fn scan_expr(
        &mut self,
        e: &Expr,
        votes: &mut HashMap<u32, i32>,
        first: &mut HashMap<u32, bool>,
        order: &mut Vec<u32>,
    ) {
        self.scan_expr_inner(e, votes, first, order, false);
    }

    fn scan_expr_inner(
        &mut self,
        e: &Expr,
        votes: &mut HashMap<u32, i32>,
        first: &mut HashMap<u32, bool>,
        order: &mut Vec<u32>,
        in_addr: bool,
    ) {
        match e.op {
            Op::Var(v) => self.mention(v, first, order),
            // Assigned inside an expression: it cannot be declared there, so it counts
            // as mentioned before any declaration could be.
            Op::SetVar(v) => {
                self.vars[v as usize].assigned = true;
                self.mention(v, first, order);
                self.vars[v as usize].reads = self.vars[v as usize].reads.saturating_sub(1);
            }
            Op::StackAddr(o) if !in_addr => self.touch_obj(o, 0, Ty::Void, false),
            Op::VStackAddr(o, k) if !in_addr => self.touch_obj(o as i64, k as i64, Ty::Void, false),
            // What whole vector registers are stored to and loaded from is a vector.
            Op::IntrinSE(n) => {
                let at = crate::stack::whole_register_address(&self.i.f.strs[n as usize]);
                match at.and_then(|k| e.args.get(k)).map(|a| a.op) {
                    Some(Op::StackAddr(o)) => self.touch_obj(o, 0, Ty::VScal, false),
                    Some(Op::VStackAddr(o, k)) => self.touch_obj(o as i64, k as i64, Ty::VScal, false),
                    _ => {}
                }
            }
            Op::Load if e.args.len() == 1 => {
                self.scan_addr(&e.args[0], e.ty, votes, first, order);
                return;
            }
            _ => {}
        }
        let vote = match e.op {
            Op::Ult | Op::Ule | Op::LShr | Op::UDiv | Op::URem | Op::Zext | Op::UToF => -1,
            Op::Slt | Op::Sle | Op::AShr | Op::SDiv | Op::SRem | Op::Sext | Op::SToF => 1,
            _ => 0,
        };
        for (k, a) in e.args.iter().enumerate() {
            if vote != 0 && !(matches!(e.op, Op::LShr | Op::AShr) && k == 1) {
                if let Op::Var(v) = a.op {
                    *votes.entry(v).or_insert(0) += vote;
                }
            }
            let sub_addr = in_addr && matches!(e.op, Op::Add | Op::Sub | Op::Mul | Op::Shl);
            self.scan_expr_inner(a, votes, first, order, sub_addr);
        }
    }

    // ---------- types ----------

    fn declare(&self, ty: TypeId, name: &str) -> String {
        let t = self.types();
        let mut dims = String::new();
        let mut cur = ty;
        for _ in 0..8 {
            match t.get(cur) {
                Type::Array { elem, count } => {
                    match count {
                        Some(n) => dims.push_str(&format!("[{n}]")),
                        None => dims.push_str("[]"),
                    }
                    cur = *elem;
                }
                _ => break,
            }
        }
        if let Type::Pointer { to } = t.get(cur) {
            if matches!(t.get(t.resolve(*to)), Type::Function) {
                return format!("void (*{name}{dims})()");
            }
        }
        let tn = t.name_of(cur);
        if tn.ends_with('*') {
            format!("{tn}{name}{dims}")
        } else {
            format!("{tn} {name}{dims}")
        }
    }

    fn var_decl(&self, v: &VarOut) -> String {
        match (v.dty, v.vty) {
            (Some(t), _) => self.declare(t, &v.name),
            (None, Some(t)) => format!("{} {}", t.name(), v.name),
            (None, None) => format!("{} {}", ty_name(v.ty, v.signed), v.name),
        }
    }

    /// Pointee type if `t` is a pointer (or array, which decays).
    fn pointee(&self, t: TypeId) -> Option<TypeId> {
        let ty = self.types();
        match ty.get(ty.resolve(t)) {
            Type::Pointer { to } => Some(*to),
            _ => None,
        }
    }

    fn type_signed(&self, t: TypeId) -> bool {
        crate::lift::scalar_of(self.types(), t)
            .map(|x| x.1)
            .unwrap_or(true)
    }

    /// Walk from an object of type `ty` to the scalar at byte `off`, consuming index
    /// terms, appending `.field` / `[i]` to `s`.
    fn path(
        &self,
        ty: TypeId,
        off: u64,
        terms: &mut Vec<(String, i64)>,
        size: u64,
        s: &mut String,
    ) -> Option<TypeId> {
        let t = self.types();
        let mut ty = ty;
        let mut off = off;
        for _ in 0..16 {
            let r = t.resolve(ty);
            match t.get(r) {
                Type::Struct { fields, .. } => {
                    // Whole-object access of a struct that has exactly this size.
                    let fld = fields
                        .iter()
                        .filter(|f| {
                            f.offset <= off
                                && off < f.offset + t.size_of(f.ty, 8).unwrap_or(1).max(1)
                        })
                        .max_by_key(|f| f.offset)?;
                    s.push('.');
                    s.push_str(if fld.name.is_empty() {
                        "<anon>"
                    } else {
                        &fld.name
                    });
                    off -= fld.offset;
                    ty = fld.ty;
                }
                Type::Array { elem, .. } => {
                    let es = t.size_of(*elem, 8).filter(|x| *x > 0)?;
                    let k = off / es;
                    off %= es;
                    let idx = terms
                        .iter()
                        .position(|x| x.1 == es as i64)
                        .map(|p| terms.remove(p).0);
                    match (idx, k) {
                        (Some(i), 0) => s.push_str(&format!("[{i}]")),
                        (Some(i), k) => s.push_str(&format!("[{i} + {k}]")),
                        (None, k) => s.push_str(&format!("[{k}]")),
                    }
                    ty = *elem;
                }
                Type::Int { .. }
                | Type::Float { .. }
                | Type::Pointer { .. }
                | Type::Bool
                | Type::Enum { .. } => {
                    // A narrower access to the start of a scalar is reported through
                    // `size` mismatch: callers cast the address of the element.
                    if off == 0
                        && terms.is_empty()
                        && t.size_of(r, 8).map(|x| x >= size).unwrap_or(false)
                    {
                        return Some(ty);
                    }
                    return None;
                }
                _ => return None,
            }
        }
        None
    }

    // ---------- constants and addresses ----------

    fn int_lit(&self, c: u64, ty: Ty, hex: bool) -> P {
        let bits = ty.bits().max(1);
        let c = c & ty.mask();
        let sv = sext(c, bits);
        let mut p = if hex && c > 9 {
            P::new(
                format!("{c:#x}"),
                16,
                if c > u32::MAX as u64 { 64 } else { 32 },
                c <= i32::MAX as u64 || (c > u32::MAX as u64 && c <= i64::MAX as u64),
            )
        } else if sv < 0 && sv >= -65536 && bits >= 8 {
            P::new(format!("{sv}"), 15, if bits > 32 { 64 } else { 32 }, true)
        } else if c < 65536 {
            P::new(format!("{c}"), 16, 32, true)
        } else {
            let w = if c > u32::MAX as u64 { 64 } else { 32 };
            P::new(
                format!("{c:#x}"),
                16,
                w,
                (w == 32 && c <= i32::MAX as u64) || (w == 64 && c <= i64::MAX as u64),
            )
        };
        p.lit = true;
        p
    }

    fn float_lit(&self, bits: u64, ty: Ty) -> String {
        let (v, sfx) = match ty {
            Ty::F16 => (crate::half::to_f64(bits as u16), "f16"),
            Ty::BF16 => (crate::half::bf16_to_f64(bits as u16), "bf16"),
            Ty::F32 => (f32::from_bits(bits as u32) as f64, "f"),
            _ => (f64::from_bits(bits), ""),
        };
        if v.is_nan() {
            return "NAN".into();
        }
        if v.is_infinite() {
            return if v > 0.0 {
                "INFINITY".into()
            } else {
                "-INFINITY".into()
            };
        }
        let s = if ty == Ty::F32 {
            format!("{:?}", f32::from_bits(bits as u32))
        } else {
            format!("{v:?}")
        };
        format!("{s}{sfx}")
    }

    fn string_at(&self, a: u64) -> Option<String> {
        // Read in small pieces so a string near the end of its section is still found.
        let mut data: Vec<u8> = Vec::new();
        'outer: for k in 0..16u64 {
            match self.i.ctx.read(a.wrapping_add(k * 16), 16) {
                Some(d) => {
                    data.extend_from_slice(&d);
                    if d.contains(&0) {
                        break;
                    }
                }
                None => {
                    for m in (1..16usize).rev() {
                        if let Some(d) = self.i.ctx.read(a.wrapping_add(k * 16), m) {
                            data.extend_from_slice(&d);
                            break 'outer;
                        }
                    }
                    break;
                }
            }
        }
        let end = data.iter().position(|&b| b == 0)?;
        if end == 0 {
            return None;
        }
        let bytes = &data[..end];
        if !bytes
            .iter()
            .all(|&b| (0x20..0x7f).contains(&b) || b == b'\n' || b == b'\t' || b == b'\r')
        {
            return None;
        }
        let mut s = String::from("\"");
        for (k, &b) in bytes.iter().enumerate() {
            if k >= 60 {
                s.push_str("...");
                break;
            }
            match b {
                b'\n' => s.push_str("\\n"),
                b'\t' => s.push_str("\\t"),
                b'\r' => s.push_str("\\r"),
                b'"' => s.push_str("\\\""),
                b'\\' => s.push_str("\\\\"),
                _ => s.push(b as char),
            }
        }
        s.push('"');
        Some(s)
    }

    fn code_name(&self, a: u64) -> String {
        if let Some(n) = self.i.ctx.symbol_at(a) {
            return n;
        }
        match self.i.ctx.symbol_containing(a) {
            Some((n, 0)) => n,
            _ => format!("sub_{a:x}"),
        }
    }

    /// A constant address used as a value.
    fn addr_value(&self, a: u64) -> P {
        if let Some(d) = self.i.dbg {
            if let Some(&(_, var)) = d.globals.iter().find(|g| g.0 == a) {
                return P::new(format!("&{}", d.vars[var].name), 15, 64, false);
            }
        }
        if let Some(n) = self.i.ctx.symbol_at(a) {
            return P::new(format!("&{n}"), 15, 64, false);
        }
        if let Some(s) = self.string_at(a) {
            return P::new(s, 16, 64, false);
        }
        if let Some((n, off)) = self.i.ctx.symbol_containing(a) {
            if off == 0 {
                return P::new(format!("&{n}"), 15, 64, false);
            }
            return P::new(format!("(char *)&{n} + {off}"), 12, 64, false);
        }
        P::new(format!("(void *){a:#x}"), 15, 64, false)
    }

    /// The address of a place in the frame, as a value.
    fn stack_value(&mut self, off: i64, vk: i64) -> P {
        if let Some(d) = self.i.dbg {
            if let Some((var, delta)) = d.place_var_at(off, vk, None) {
                let v = &d.vars[var];
                let is_array =
                    v.ty.map(|t| {
                        matches!(
                            self.types().get(self.types().resolve(t)),
                            Type::Array { .. }
                        )
                    })
                    .unwrap_or(false);
                if delta == 0 {
                    return P::new(
                        if is_array {
                            v.name.clone()
                        } else {
                            format!("&{}", v.name)
                        },
                        if is_array { 16 } else { 15 },
                        64,
                        false,
                    );
                }
                // Address of a member.
                if let Some(t) = v.ty {
                    let mut path = String::new();
                    let mut cur = t;
                    let mut o = delta;
                    // Descend through structs / arrays as far as offsets line up.
                    let tt = self.types();
                    for _ in 0..8 {
                        let r = tt.resolve(cur);
                        match tt.get(r) {
                            Type::Struct { fields, .. } => {
                                let Some(fld) = fields
                                    .iter()
                                    .filter(|f| f.offset <= o)
                                    .max_by_key(|f| f.offset)
                                else {
                                    break;
                                };
                                path.push('.');
                                path.push_str(&fld.name);
                                o -= fld.offset;
                                cur = fld.ty;
                            }
                            Type::Array { elem, .. } => {
                                let Some(es) = tt.size_of(*elem, 8).filter(|x| *x > 0) else {
                                    break;
                                };
                                path.push_str(&format!("[{}]", o / es));
                                o %= es;
                                cur = *elem;
                            }
                            _ => break,
                        }
                        if o == 0 {
                            break;
                        }
                    }
                    if o == 0 {
                        return P::new(format!("&{}{}", v.name, path), 15, 64, false);
                    }
                }
                return P::new(format!("(char *)&{} + {}", v.name, delta), 12, 64, false);
            }
        }
        match self.objs.get(&(off, vk)) {
            Some(o) => {
                if o.array {
                    P::new(o.name.clone(), 16, 64, false)
                } else {
                    P::new(format!("&{}", o.name), 15, 64, false)
                }
            }
            None => P::new(format!("&{}", place_name(off, vk)), 15, 64, false),
        }
    }

    // ---------- memory accesses ----------

    fn mem(&mut self, addr: &Expr, ty: Ty) -> P {
        let size = ty.bytes();
        let mut l = ELin::default();
        elin(addr, 1, &mut l, 0);
        let default_sg = !std::mem::take(&mut self.load_unsigned);
        let ty_name = |t: Ty, _s: bool| ty_name(t, default_sg);
        // Print the index terms once.
        let mut terms: Vec<(P, i64)> = Vec::with_capacity(l.terms.len());
        for (e, k) in &l.terms {
            // Indexes read better without their extension.
            let inner = match e.op {
                Op::Sext | Op::Zext if e.args.len() == 1 && e.args[0].ty != Ty::I1 => self.ex(e),
                _ => self.ex(e),
            };
            terms.push((inner, *k));
        }
        let done = |s: String, prec: u8, fin: Option<TypeId>, me: &Self| -> P {
            // Part of a wider element: go through its address.
            if let Some(t) = fin {
                if me.types().size_of(t, 8) != Some(size) {
                    let inner = if prec < 15 { format!("({s})") } else { s };
                    return P::new(
                        format!("*({} *)&{inner}", ty_name(ty, true)),
                        15,
                        ty.bits(),
                        true,
                    );
                }
            }
            let sg = fin.map(|t| me.type_signed(t)).unwrap_or(default_sg);
            let mut p = P::new(s, prec, ty.bits(), sg);
            p.dty = fin;
            p
        };
        let tstr = |terms: &[(P, i64)]| -> Vec<(String, i64)> {
            terms.iter().map(|(p, k)| (p.paren(3), *k)).collect()
        };
        // (a) stack object
        if let Some(o) = l.stack {
            let off = o.wrapping_add(l.c);
            if let Some(d) = self.i.dbg {
                if let Some((var, delta)) = d.place_var_at(off, l.vk, None) {
                    let v = &d.vars[var];
                    if let Some(t) = v.ty {
                        let mut ts = tstr(&terms);
                        let mut path = String::new();
                        if let Some(fin) = self.path(t, delta, &mut ts, size, &mut path) {
                            if ts.is_empty() {
                                return done(format!("{}{}", v.name, path), 16, Some(fin), self);
                            }
                        }
                    }
                    // Known object, unexplained access.
                    let mut a = format!("(char *)&{}", v.name);
                    if delta != 0 {
                        a.push_str(&format!(" + {delta}"));
                    }
                    for (p, k) in &terms {
                        a.push_str(&self.term_text(p, *k));
                    }
                    return done(format!("*({} *)({a})", ty_name(ty, true)), 15, None, self);
                }
            }
            let (name, elem, array) = match self.objs.get(&(off, l.vk)) {
                Some(o) => (o.name.clone(), o.elem, o.array),
                None => (place_name(off, l.vk), ty, false),
            };
            if terms.is_empty() {
                if elem == ty {
                    return done(
                        if array { format!("{name}[0]") } else { name },
                        16,
                        None,
                        self,
                    );
                }
                return done(format!("*({} *)&{name}", ty_name(ty, true)), 15, None, self);
            }
            if terms.len() == 1 && terms[0].1 == size as i64 && elem == ty {
                return done(format!("{name}[{}]", terms[0].0.s), 16, None, self);
            }
            let mut a = format!("(char *)&{name}");
            for (p, k) in &terms {
                a.push_str(&self.term_text(p, *k));
            }
            return done(format!("*({} *)({a})", ty_name(ty, true)), 15, None, self);
        }
        // (b) typed pointer base
        if let Some(bi) = terms
            .iter()
            .position(|(p, k)| *k == 1 && p.dty.and_then(|t| self.pointee(t)).is_some())
        {
            let (base, _) = terms.remove(bi);
            let pt = base.dty.and_then(|t| self.pointee(t));
            if let Some(pt) = pt {
                if let Some(es) = self.types().size_of(pt, 8).filter(|x| *x > 0) {
                    let mut ts = tstr(&terms);
                    let idx = ts
                        .iter()
                        .position(|x| x.1 == es as i64)
                        .map(|p| ts.remove(p).0);
                    let k = l.c.div_euclid(es as i64);
                    let r = l.c.rem_euclid(es as i64) as u64;
                    let mut path = String::new();
                    if let Some(fin) = self.path(pt, r, &mut ts, size, &mut path) {
                        if ts.is_empty() {
                            let b = base.paren(16);
                            let s = match (&idx, k) {
                                (Some(i), 0) => format!("{b}[{i}]{path}"),
                                (Some(i), k) if k > 0 => format!("{b}[{i} + {k}]{path}"),
                                (Some(i), k) => format!("{b}[{i} - {}]{path}", -k),
                                (None, 0) => {
                                    if let Some(rest) = path.strip_prefix('.') {
                                        format!("{b}->{rest}")
                                    } else if path.is_empty() {
                                        format!("*{}", base.paren(15))
                                    } else {
                                        format!("(*{}){path}", base.paren(15))
                                    }
                                }
                                (None, k) => format!("{b}[{k}]{path}"),
                            };
                            let prec = if s.starts_with('*') { 15 } else { 16 };
                            return done(s, prec, Some(fin), self);
                        }
                    }
                }
            }
            // Typed pointer, but the access does not fit its type: byte arithmetic.
            let mut a = format!("(char *){}", base.paren(15));
            for (p, k) in &terms {
                a.push_str(&self.term_text(p, *k));
            }
            if l.c != 0 {
                a.push_str(&if l.c < 0 {
                    format!(" - {}", -l.c)
                } else {
                    format!(" + {}", l.c)
                });
            }
            return done(format!("*({} *)({a})", ty_name(ty, true)), 15, None, self);
        }
        // (c) global
        if terms.len() <= 1 && (l.addr || l.c as u64 >= 0x1000) {
            let a = l.c as u64;
            if let Some(d) = self.i.dbg {
                let hit = d.globals.iter().find(|g| {
                    let sz = d.vars[g.1]
                        .ty
                        .and_then(|t| self.types().size_of(t, 8))
                        .unwrap_or(1);
                    a >= g.0 && a < g.0 + sz.max(1)
                });
                if let Some(&(ga, var)) = hit {
                    if let Some(t) = d.vars[var].ty {
                        let mut ts = tstr(&terms);
                        let mut path = String::new();
                        if let Some(fin) = self.path(t, a - ga, &mut ts, size, &mut path) {
                            if ts.is_empty() {
                                return done(
                                    format!("{}{}", d.vars[var].name, path),
                                    16,
                                    Some(fin),
                                    self,
                                );
                            }
                        }
                    }
                }
            }
            if let Some((name, off)) = self.i.ctx.symbol_containing(a) {
                let scaled = terms.first().map(|t| t.1 == size as i64).unwrap_or(true);
                if scaled && off % size.max(1) == 0 {
                    let k = off / size.max(1);
                    let s = match (terms.first(), k) {
                        (None, 0) => name,
                        (None, k) => format!("{name}[{k}]"),
                        (Some((p, _)), 0) => format!("{name}[{}]", p.s),
                        (Some((p, _)), k) => format!("{name}[{} + {k}]", p.paren(12)),
                    };
                    return done(s, 16, None, self);
                }
            } else if terms.is_empty() && ty.is_float() {
                // Unnamed constant-pool entry.
                if let Some(d) = self.i.ctx.read(a, size as usize) {
                    let mut raw = [0u8; 8];
                    raw[..d.len().min(8)].copy_from_slice(&d[..d.len().min(8)]);
                    return done(self.float_lit(u64::from_le_bytes(raw), ty), 16, None, self);
                }
            }
        }
        // (d) anything else
        if terms.is_empty() && l.stack.is_none() {
            return done(
                format!("*({} *){:#x}", ty_name(ty, true), l.c as u64),
                15,
                None,
                self,
            );
        }
        let a = self.ex(addr);
        done(
            format!("*({} *){}", ty_name(ty, true), a.paren(16)),
            15,
            None,
            self,
        )
    }

    fn term_text(&self, p: &P, k: i64) -> String {
        match k {
            1 => format!(" + {}", p.paren(13)),
            -1 => format!(" - {}", p.paren(13)),
            k if k < 0 => format!(" - {} * {}", p.paren(13), -k),
            k => format!(" + {} * {}", p.paren(13), k),
        }
    }

    /// Address arithmetic on a typed pointer or a stack/global object, as a value.
    fn addr_expr(&mut self, e: &Expr) -> Option<P> {
        let mut l = ELin::default();
        elin(e, 1, &mut l, 0);
        if let Some(o) = l.stack {
            let base = self.stack_value(o.wrapping_add(if l.terms.is_empty() { l.c } else { 0 }), l.vk);
            if l.terms.is_empty() {
                return Some(base);
            }
            // &obj + index
            let mut s = if base.s.starts_with('&') {
                format!("(char *){}", base.s)
            } else {
                format!("(char *){}", base.paren(15))
            };
            let terms: Vec<(P, i64)> = l.terms.iter().map(|(x, k)| (self.ex(x), *k)).collect();
            for (p, k) in &terms {
                s.push_str(&self.term_text(p, *k));
            }
            if l.c != 0 {
                s.push_str(&if l.c < 0 {
                    format!(" - {}", -l.c)
                } else {
                    format!(" + {}", l.c)
                });
            }
            return Some(P::new(s, 12, 64, false));
        }
        if l.addr && l.terms.is_empty() {
            return Some(self.addr_value(l.c as u64));
        }
        if l.terms.is_empty() {
            return None;
        }
        // Typed pointer + offset.
        let mut terms: Vec<(P, i64)> = l.terms.iter().map(|(x, k)| (self.ex(x), *k)).collect();
        let bi = terms
            .iter()
            .position(|(p, k)| *k == 1 && p.dty.and_then(|t| self.pointee(t)).is_some())?;
        let (base, _) = terms.remove(bi);
        let bty = base.dty;
        let pt = bty.and_then(|t| self.pointee(t))?;
        let es = self.types().size_of(pt, 8).filter(|x| *x > 0)? as i64;
        let mut out: Option<String> = None;
        if terms.iter().all(|(_, k)| k % es == 0) && l.c % es == 0 {
            // p + i, p - 1
            let mut s = base.paren(12);
            for (p, k) in &terms {
                s.push_str(&self.term_text(p, k / es));
            }
            let c = l.c / es;
            if c != 0 {
                s.push_str(&if c < 0 {
                    format!(" - {}", -c)
                } else {
                    format!(" + {c}")
                });
            }
            out = Some(s);
        } else if terms.iter().all(|(_, k)| *k == es) && terms.len() <= 1 {
            // &p[i].field / &p->field
            let r = l.c.rem_euclid(es) as u64;
            let k = l.c.div_euclid(es);
            let mut path = String::new();
            let mut cur = pt;
            let mut o = r;
            let tt = self.types();
            for _ in 0..8 {
                if o == 0 && !path.is_empty() {
                    break;
                }
                let rr = tt.resolve(cur);
                match tt.get(rr) {
                    Type::Struct { fields, .. } => {
                        let Some(fld) = fields
                            .iter()
                            .filter(|f| f.offset <= o)
                            .max_by_key(|f| f.offset)
                        else {
                            break;
                        };
                        path.push('.');
                        path.push_str(&fld.name);
                        o -= fld.offset;
                        cur = fld.ty;
                    }
                    _ => break,
                }
            }
            if o == 0 && !path.is_empty() {
                let b = base.paren(16);
                let s = match (terms.first(), k) {
                    (Some((i, _)), 0) => format!("&{b}[{}]{path}", i.s),
                    (Some((i, _)), k) => format!("&{b}[{} + {k}]{path}", i.paren(12)),
                    (None, 0) => format!("&{b}->{}", &path[1..]),
                    (None, k) => format!("&{b}[{k}]{path}"),
                };
                let mut p = P::new(s, 15, 64, false);
                p.dty = None;
                return Some(p);
            }
        }
        let s = match out {
            Some(s) => s,
            None => {
                let mut s = format!("(char *){}", base.paren(15));
                for (p, k) in &terms {
                    s.push_str(&self.term_text(p, *k));
                }
                if l.c != 0 {
                    s.push_str(&if l.c < 0 {
                        format!(" - {}", -l.c)
                    } else {
                        format!(" + {}", l.c)
                    });
                }
                let p = P::new(s, 12, 64, false);
                return Some(p);
            }
        };
        let mut p = P::new(s, 12, 64, false);
        p.dty = bty;
        Some(p)
    }

    // ---------- expressions ----------

    fn cast(&self, p: &P, bits: u32, signed: bool) -> P {
        if p.lit {
            return p.clone();
        }
        // Re-casting a cast of the same width: only the signedness changes.
        let inner = match &p.cast_of {
            Some(i) if p.w == bits => i.clone(),
            _ => p.paren(15),
        };
        let mut q = P::new(
            format!("({}){}", mty(bits, signed), inner),
            15,
            bits,
            signed,
        );
        q.cast_of = Some(inner);
        q
    }

    /// Make `p` a faithful `irw`-bit value of the wanted signedness.
    fn exact(&self, p: P, irw: u32, want: Option<bool>) -> P {
        if p.lit {
            return p;
        }
        let sg = want.unwrap_or(p.sg);
        if p.junk || p.w != irw || p.sg != sg {
            if !p.junk && p.w == irw && p.sg == sg {
                return p;
            }
            // An elided extension already has the right value once converted.
            if !p.junk && p.w < irw && want.is_none() {
                return p;
            }
            return self.cast(&p, irw, sg);
        }
        p
    }

    fn bin_arith(&mut self, e: &Expr, op: &str, prec: u8, hex: bool) -> P {
        let w = e.ty.bits();
        let mut a = self.ex(&e.args[0]);
        let mut b = if hex && e.args[1].as_const().is_some() && e.args[1].ty.is_int() {
            self.int_lit(e.args[1].as_const().unwrap_or(0), e.args[1].ty, true)
        } else {
            self.ex(&e.args[1])
        };
        let mut r = 32.max(a.w).max(b.w);
        if w == 64 && r < 64 {
            if a.lit {
                b = self.cast(&b, 64, b.sg);
            } else {
                a = self.cast(&a, 64, a.sg);
            }
            r = 64;
        }
        let sg = !((a.w == r && !a.sg && !a.lit) || (b.w == r && !b.sg && !b.lit));
        // `a | b < c` is legal but nobody reads it correctly.
        let clar = |p: &P, min: u8| -> String {
            if (prec <= 8 && (p.prec == 9 || p.prec == 10))
                || (prec == 11 && (p.prec == 12 || p.prec == 13))
            {
                format!("({})", p.s)
            } else {
                p.paren(min)
            }
        };
        let s = format!("{} {op} {}", clar(&a, prec), clar(&b, prec + 1));
        let mut p = P::new(s, prec, r, sg);
        p.junk = w < r;
        p
    }

    fn cmp(&mut self, e: &Expr) -> P {
        let (x, y) = (&e.args[0], &e.args[1]);
        let w = x.ty.bits();
        // Constant on the right.
        let flip = x.as_const().is_some() && y.as_const().is_none() && x.ty.is_int();
        let (l, r) = if flip { (y, x) } else { (x, y) };
        let (sym, want): (&str, Option<bool>) = match (e.op, flip) {
            (Op::Eq, _) => ("==", None),
            (Op::Ne, _) => ("!=", None),
            (Op::Slt, false) => ("<", Some(true)),
            (Op::Slt, true) => (">", Some(true)),
            (Op::Sle, false) => ("<=", Some(true)),
            (Op::Sle, true) => (">=", Some(true)),
            (Op::Ult, false) => ("<", Some(false)),
            (Op::Ult, true) => (">", Some(false)),
            (Op::Ule, false) => ("<=", Some(false)),
            (_, true) => (">=", Some(false)),
            _ => ("<=", Some(false)),
        };
        let prec = if want.is_none() { 9 } else { 10 };
        let mut a = self.ex(l);
        let mut b = self.ex(r);
        // Pointer against zero.
        if want.is_none()
            && b.lit
            && r.as_const() == Some(0)
            && a.dty.and_then(|t| self.pointee(t)).is_some()
        {
            return P::new(format!("{} {sym} NULL", a.paren(prec + 1)), prec, 32, true);
        }
        if a.junk {
            a = self.cast(&a, w, want.unwrap_or(a.sg));
        }
        if b.junk {
            b = self.cast(&b, w, want.unwrap_or(b.sg));
        }
        if w < 32 {
            // Promoted to int: both sides must carry the right extension themselves.
            let s = want.unwrap_or(a.sg && b.sg);
            if !a.lit && a.sg != s {
                a = self.cast(&a, w, s);
            }
            if !b.lit && b.sg != s {
                b = self.cast(&b, w, s);
            }
        } else {
            let mut rw = 32.max(a.w).max(b.w);
            if rw < w {
                let s = want.unwrap_or(a.sg);
                if a.lit {
                    b = self.cast(&b, w, s);
                } else {
                    a = self.cast(&a, w, s);
                }
                rw = w;
            }
            if let Some(s) = want {
                let c_signed = !((a.w == rw && !a.sg && !a.lit) || (b.w == rw && !b.sg && !b.lit));
                if s && !c_signed {
                    if a.w == rw && !a.sg && !a.lit {
                        a = self.cast(&a, rw, true);
                    }
                    if b.w == rw && !b.sg && !b.lit {
                        b = self.cast(&b, rw, true);
                    }
                } else if !s && c_signed {
                    if a.lit {
                        b = self.cast(&b, rw, false);
                    } else {
                        a = self.cast(&a, rw, false);
                    }
                }
            }
        }
        // Negative literals in unsigned comparisons read as the huge values they are.
        if want == Some(false) && b.lit && b.s.starts_with('-') {
            b = self.int_lit(r.as_const().unwrap_or(0), r.ty, true);
        }
        P::new(
            format!("{} {sym} {}", a.paren(prec + 1), b.paren(prec + 1)),
            prec,
            32,
            true,
        )
    }

    fn call(&mut self, e: &Expr) -> P {
        let f = self.i.f;
        let info = f.calls.get(&e.src).cloned().unwrap_or_default();
        let syscall = f.syscalls.contains(&e.src);
        let mut sg = true;
        let name = if syscall {
            "syscall".to_string()
        } else {
            match e.args.first().and_then(|t| t.as_const()) {
                Some(a) => self.code_name(a),
                None => match e.args.first() {
                    Some(t) => {
                        let p = self.ex(t);
                        format!("(*{})", p.paren(15))
                    }
                    None => "(*?)".to_string(),
                },
            }
        };
        let mut dty = None;
        if let Some(s) = &info.sig {
            if let Some(r) = s.ret {
                sg = self.type_signed(r);
                dty = Some(r);
            }
        }
        let mut args: Vec<String> = Vec::new();
        for a in e.args.iter().skip(1) {
            // Float arguments travel in vector registers; show the scalar.
            let a = if a.op == Op::VecFrom && a.args.len() == 1 {
                &a.args[0]
            } else {
                a
            };
            let p = self.top(a);
            args.push(p.paren(3));
        }
        let mut p = P::new(
            format!("{name}({})", args.join(", ")),
            16,
            e.ty.bits().max(32),
            sg,
        );
        if e.ty.bits() < 32 && e.ty.is_int() {
            p.w = e.ty.bits();
        }
        p.dty = dty.filter(|t| self.types().size_of(*t, 8) == Some(e.ty.bytes()));
        p
    }

    /// Expression in a position that converts implicitly (assignment, argument,
    /// return): an outer truncation need not be written.
    fn top(&mut self, e: &Expr) -> P {
        if e.op == Op::Trunc && e.args.len() == 1 && e.ty != Ty::I1 {
            return self.ex(&e.args[0]);
        }
        self.ex(e)
    }

    fn ex(&mut self, e: &Expr) -> P {
        let w = e.ty.bits();
        let fl = e.ty.is_float();
        match e.op {
            Op::Var(v) => {
                let vo = &self.vars[v as usize];
                let mut p = P::new(
                    vo.name.clone(),
                    16,
                    if vo.ty == Ty::I1 { 32 } else { vo.ty.bits() },
                    vo.signed,
                );
                p.dty = vo.dty;
                p
            }
            Op::Const(c) => {
                if fl {
                    P::new(self.float_lit(c, e.ty), 16, w, true)
                } else if e.ty.is_vec() {
                    P::new("__zero()".into(), 16, w, true)
                } else {
                    self.int_lit(c, e.ty, false)
                }
            }
            Op::Addr(a) => self.addr_value(a),
            Op::StackAddr(o) => self.stack_value(o, 0),
            Op::VStackAddr(o, k) => self.stack_value(o as i64, k as i64),
            Op::Undef => P::new("__undef".into(), 16, w.max(32), true),
            Op::Add | Op::Sub if e.ty == Ty::I64 && e.args.len() == 2 => {
                if let Some(p) = self.addr_expr(e) {
                    return p;
                }
                self.add_sub(e)
            }
            Op::Add | Op::Sub if e.args.len() == 2 => self.add_sub(e),
            Op::Mul => self.bin_arith(e, "*", 13, false),
            Op::And | Op::Or if e.ty == Ty::I1 => {
                // Non-short-circuit logic on pure conditions.
                let e2 = Expr {
                    op: if e.op == Op::And { Op::LAnd } else { Op::LOr },
                    ty: Ty::I1,
                    args: e.args.clone(),
                    src: e.src,
                };
                self.ex(&e2)
            }
            Op::Xor if e.ty == Ty::I1 => {
                let a = self.ex(&e.args[0]);
                let b = self.ex(&e.args[1]);
                P::new(format!("{} != {}", a.paren(10), b.paren(10)), 9, 32, true)
            }
            Op::And => self.bin_arith(e, "&", 8, true),
            Op::Or => self.bin_arith(e, "|", 6, true),
            Op::Xor => self.bin_arith(e, "^", 7, true),
            Op::Shl => self.bin_arith(e, "<<", 11, false),
            Op::LShr | Op::AShr | Op::UDiv | Op::SDiv | Op::URem | Op::SRem => {
                let signed = matches!(e.op, Op::AShr | Op::SDiv | Op::SRem);
                let (sym, prec) = match e.op {
                    Op::LShr | Op::AShr => (">>", 11),
                    Op::UDiv | Op::SDiv => ("/", 13),
                    _ => ("%", 13),
                };
                let a = self.ex(&e.args[0]);
                let a = self.exact(a, w, Some(signed));
                let b = self.ex(&e.args[1]);
                let b = if sym == ">>" {
                    b
                } else {
                    self.exact(b, w, Some(signed))
                };
                let a = if a.lit && !signed {
                    self.int_lit(e.args[0].as_const().unwrap_or(0), e.args[0].ty, true)
                } else {
                    a
                };
                let cw = 32.max(a.w);
                let mut p = P::new(
                    format!("{} {sym} {}", a.paren(prec), b.paren(prec + 1)),
                    prec,
                    cw,
                    signed,
                );
                p.junk = false;
                p
            }
            Op::Rotl | Op::Rotr | Op::MulHS | Op::MulHU | Op::MulHSU => {
                let name = match e.op {
                    Op::Rotl => "__rol",
                    Op::Rotr => "__ror",
                    Op::MulHS => "__mulh",
                    Op::MulHU => "__mulhu",
                    _ => "__mulhsu",
                };
                let a = self.ex(&e.args[0]);
                let b = self.ex(&e.args[1]);
                P::new(
                    format!("{name}({}, {})", a.s, b.s),
                    16,
                    w.max(32),
                    e.op != Op::MulHU,
                )
            }
            Op::Neg => {
                let a = self.ex(&e.args[0]);
                let mut p = P::new(format!("-{}", a.paren(15)), 15, 32.max(a.w), a.sg);
                p.junk = w < p.w;
                p
            }
            Op::Not | Op::LNot => {
                let a = self.ex(&e.args[0]);
                if e.ty == Ty::I1 || e.op == Op::LNot {
                    P::new(format!("!{}", a.paren(15)), 15, 32, true)
                } else {
                    let mut p = P::new(format!("~{}", a.paren(15)), 15, 32.max(a.w), a.sg);
                    p.junk = w < p.w;
                    p
                }
            }
            Op::SetVar(v) => {
                let value = self.ex(&e.args[0]);
                let vo = &self.vars[v as usize];
                let mut p = P::new(
                    format!("{} = {}", vo.name, value.paren(3)),
                    2,
                    if vo.ty == Ty::I1 { 32 } else { vo.ty.bits() },
                    vo.signed,
                );
                p.dty = vo.dty;
                p
            }
            Op::Seq => {
                // `(v = e, v == k)` reads better as `(v = e) == k`.
                if let [set, test] = e.args.as_slice() {
                    if let (Op::SetVar(v), Op::Eq | Op::Ne | Op::Slt | Op::Sle | Op::Ult | Op::Ule) = (set.op, test.op) {
                        let direct = test.args.len() == 2 && test.args[0].op == Op::Var(v) && !test.args[1].mentions(v);
                        if direct {
                            let mut folded = test.clone();
                            folded.args[0] = set.clone();
                            return self.ex(&folded);
                        }
                    }
                }
                let parts: Vec<String> = e.args.iter().map(|a| self.ex(a).paren(2)).collect();
                let last = e.args.last().map(|a| self.ex(a));
                let mut p = P::new(parts.join(", "), 1, last.as_ref().map_or(32, |l| l.w), last.as_ref().is_none_or(|l| l.sg));
                p.dty = last.and_then(|l| l.dty);
                p
            }
            Op::LAnd | Op::LOr => {
                let (sym, prec) = if e.op == Op::LAnd {
                    ("&&", 5)
                } else {
                    ("||", 4)
                };
                let parts: Vec<String> = e
                    .args
                    .iter()
                    .map(|a| {
                        let p = self.ex(a);
                        // Mixed && / || always get parentheses.
                        let mixed = matches!(a.op, Op::LAnd | Op::LOr) && a.op != e.op;
                        if mixed {
                            format!("({})", p.s)
                        } else {
                            p.paren(prec)
                        }
                    })
                    .collect();
                P::new(parts.join(&format!(" {sym} ")), prec, 32, true)
            }
            Op::Eq | Op::Ne | Op::Slt | Op::Sle | Op::Ult | Op::Ule => self.cmp(e),
            Op::Zext | Op::Sext => {
                let inner = &e.args[0];
                if e.op == Op::Zext && inner.op == Op::Load {
                    self.load_unsigned = true;
                }
                let p = self.ex(inner);
                self.load_unsigned = false;
                if inner.ty == Ty::I1 {
                    return if e.op == Op::Zext {
                        p
                    } else {
                        P::new(format!("-{}", p.paren(15)), 15, 32, true)
                    };
                }
                let want = e.op == Op::Sext;
                let iw = inner.ty.bits();
                if p.lit {
                    return p;
                }
                if inner.op == Op::Trunc && inner.args.len() == 1 {
                    // One cast does both jobs.
                    let q = self.ex(&inner.args[0]);
                    return self.cast(&q, iw, want);
                }
                if p.junk || p.w != iw || p.sg != want {
                    self.cast(&p, iw, want)
                } else {
                    // Same value once C widens it.
                    let mut q = p;
                    q.dty = None;
                    q
                }
            }
            Op::Trunc => {
                let p = self.ex(&e.args[0]);
                if e.ty == Ty::I1 {
                    return P::new(format!("{} & 1", p.paren(9)), 8, 32, true);
                }
                let sg = p.sg;
                self.cast(&p, w, sg)
            }
            Op::InsLow => {
                let lw = e.args[1].ty;
                let a = self.ex(&e.args[0]);
                let b = self.ex(&e.args[1]);
                let b = self.exact(b, lw.bits(), Some(false));
                P::new(
                    format!("{} & ~{:#x} | {}", a.paren(9), lw.mask(), b.paren(7)),
                    6,
                    64,
                    false,
                )
            }
            Op::Select => {
                let c = self.ex(&e.args[0]);
                let a = self.ex(&e.args[1]);
                let b = self.ex(&e.args[2]);
                let mut p = P::new(
                    format!("{} ? {} : {}", c.paren(4), a.paren(4), b.paren(3)),
                    3,
                    a.w.max(b.w).max(if fl { w } else { 32 }),
                    a.sg && b.sg,
                );
                p.junk = a.junk || b.junk;
                if a.dty.is_some() && a.dty == b.dty {
                    p.dty = a.dty;
                }
                p
            }
            Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
                let (sym, prec) = match e.op {
                    Op::FAdd => ("+", 12),
                    Op::FSub => ("-", 12),
                    Op::FMul => ("*", 13),
                    _ => ("/", 13),
                };
                let a = self.ex(&e.args[0]);
                // `a + -b` is `a - b`, bit for bit.
                if e.op == Op::FAdd && e.args[1].op == Op::FNeg && e.args[1].args.len() == 1 {
                    let b = self.ex(&e.args[1].args[0]);
                    return P::new(format!("{} - {}", a.paren(12), b.paren(13)), 12, w, true);
                }
                let b = self.ex(&e.args[1]);
                if e.op == Op::FAdd && is_float_literal(&b.s) && b.s.starts_with('-') {
                    return P::new(format!("{} - {}", a.paren(12), &b.s[1..]), 12, w, true);
                }
                P::new(
                    format!("{} {sym} {}", a.paren(prec), b.paren(prec + 1)),
                    prec,
                    w,
                    true,
                )
            }
            Op::FNeg => {
                let a = self.ex(&e.args[0]);
                P::new(format!("-{}", a.paren(15)), 15, w, true)
            }
            Op::FAbs | Op::FSqrt => {
                let a = self.ex(&e.args[0]);
                let name = match (e.op, e.ty) {
                    (Op::FAbs, Ty::F16) => "fabsf16",
                    (Op::FAbs, Ty::F32) => "fabsf",
                    (Op::FAbs, Ty::F80) => "fabsl",
                    (Op::FAbs, _) => "fabs",
                    (_, Ty::F16) => "sqrtf16",
                    (_, Ty::F32) => "sqrtf",
                    (_, Ty::F80) => "sqrtl",
                    _ => "sqrt",
                };
                P::new(format!("{name}({})", a.s), 16, w, true)
            }
            Op::FEq | Op::FLt | Op::FLe => {
                let (sym, prec) = match e.op {
                    Op::FEq => ("==", 9),
                    Op::FLt => ("<", 10),
                    _ => ("<=", 10),
                };
                let a = self.ex(&e.args[0]);
                let b = self.ex(&e.args[1]);
                P::new(
                    format!("{} {sym} {}", a.paren(prec + 1), b.paren(prec + 1)),
                    prec,
                    32,
                    true,
                )
            }
            Op::FOne | Op::FUno => {
                let a = self.ex(&e.args[0]);
                let b = self.ex(&e.args[1]);
                let name = if e.op == Op::FOne {
                    "islessgreater"
                } else {
                    "isunordered"
                };
                P::new(format!("{name}({}, {})", a.s, b.s), 16, 32, true)
            }
            Op::SToF | Op::UToF => {
                let inner = &e.args[0];
                let a = self.ex(inner);
                let a = self.exact(a, inner.ty.bits(), Some(e.op == Op::SToF));
                P::new(
                    format!("({}){}", ty_name(e.ty, true), a.paren(15)),
                    15,
                    w,
                    true,
                )
            }
            Op::FToS | Op::FToU => {
                let a = self.ex(&e.args[0]);
                P::new(
                    format!("({}){}", mty(w, e.op == Op::FToS), a.paren(15)),
                    15,
                    w,
                    e.op == Op::FToS,
                )
            }
            Op::FConv => {
                let a = self.ex(&e.args[0]);
                // A float constant widened to `long double` is that constant.
                if e.ty == Ty::F80 && is_float_literal(&a.s) {
                    let digits = a.s.strip_suffix('f').unwrap_or(&a.s);
                    return P::new(format!("{digits}L"), 16, w, true);
                }
                P::new(
                    format!("({}){}", ty_name(e.ty, true), a.paren(15)),
                    15,
                    w,
                    true,
                )
            }
            Op::Bitcast => {
                let a = self.ex(&e.args[0]);
                let name = match (e.args[0].ty, e.ty) {
                    (_, Ty::F64) => "__bits_to_double",
                    (_, Ty::F32) => "__bits_to_float",
                    (Ty::BF16, Ty::F16) => "__bf16_as_half",
                    (_, Ty::F16) => "__bits_to_half",
                    (Ty::F16, Ty::BF16) => "__half_as_bf16",
                    (_, Ty::BF16) => "__bits_to_bf16",
                    (_, Ty::I64) => "__double_to_bits",
                    (Ty::BF16, _) => "__bf16_to_bits",
                    (Ty::F16, _) => "__half_to_bits",
                    _ => "__float_to_bits",
                };
                P::new(format!("{name}({})", a.s), 16, w, !e.ty.is_int())
            }
            Op::VecFrom => {
                let a = self.ex(&e.args[0]);
                P::new(format!("__vec({})", a.s), 16, 128, true)
            }
            Op::VecTo => {
                let a = self.ex(&e.args[0]);
                // RISC-V: the first element of a vector as a float is the float.
                if let Op::Intrin(n) = e.args[0].op {
                    if e.ty.is_float() && self.i.f.strs[n as usize] == "vfmv_f_s" {
                        return P::new(a.s, 16, w, true);
                    }
                }
                let grows = e.args[0].ty.bits() < w;
                let name = match e.ty {
                    Ty::F64 => "__f64",
                    Ty::F32 => "__f32",
                    Ty::F16 => "__f16",
                    Ty::BF16 => "__bf16",
                    Ty::I64 => "__i64",
                    Ty::I16 => "__i16",
                    // Part of a wider register, or a narrower one with the rest clear.
                    Ty::Vec => "__low128",
                    Ty::V256 if grows => "__zext256",
                    Ty::V256 => "__low256",
                    Ty::V512 => "__zext512",
                    _ => "__i32",
                };
                P::new(format!("{name}({})", a.s), 16, w, true)
            }
            Op::Load => self.mem(&e.args[0], e.ty),
            Op::Flags(k) => {
                let parts: Vec<String> = e.args.iter().map(|a| self.ex(a).s).collect();
                P::new(
                    format!(
                        "__flags_{}({})",
                        format!("{k:?}").to_lowercase(),
                        parts.join(", ")
                    ),
                    16,
                    32,
                    true,
                )
            }
            Op::Cond(cc) => {
                let a = self.ex(&e.args[0]);
                P::new(format!("__cc_{}({})", cc.name(), a.s), 16, 32, true)
            }
            Op::Call => self.call(e),
            Op::RetF => {
                let a = self.ex(&e.args[0]);
                P::new(format!("__fret({})", a.s), 16, 128, true)
            }
            Op::Intrin(n) | Op::IntrinSE(n) => {
                let name = self.i.f.strs.get(n as usize).cloned().unwrap_or_default();
                let mut parts: Vec<String> = e.args.iter().map(|a| self.top(a).paren(3)).collect();
                // A RISC-V vector operation that rounds has the mode in front of the
                // vector length: by name where it is a known one.
                if self.i.arch == Arch::Riscv64 && e.args.len() >= 2 {
                    let at = e.args.len() - 2;
                    let names: &[&str] = match crate::rvv::rounding(&name) {
                        Some(crate::rvv::Rounding::Fixed) if self.i.f.vec_unrounded.contains(&e.src) => &[],
                        Some(crate::rvv::Rounding::Fixed) => &crate::rvv::VXRM_NAMES,
                        Some(crate::rvv::Rounding::Float) if crate::lift_rvv::takes_frm(&name) => {
                            &crate::rvv::FRM_NAMES
                        }
                        _ => &[],
                    };
                    if let Some(mode) = e.args[at].as_const().and_then(|k| names.get(k as usize)) {
                        parts[at] = mode.to_string();
                    }
                }
                P::new(format!("{name}({})", parts.join(", ")), 16, w.max(32), true)
            }
            _ => P::new(
                format!("__op_{:?}", e.op).to_lowercase(),
                16,
                w.max(32),
                true,
            ),
        }
    }

    fn add_sub(&mut self, e: &Expr) -> P {
        // x + (-k) reads better as x - k.
        if e.op == Op::Add {
            if let Some(c) = e.args[1].as_const() {
                let bits = e.args[1].ty.bits();
                let sv = sext(c, bits);
                if sv < 0 && sv > -0x10000 && e.args[1].ty.is_int() {
                    let neg = Expr::cst((-sv) as u64, e.args[1].ty);
                    let e2 = Expr {
                        op: Op::Sub,
                        ty: e.ty,
                        args: vec![e.args[0].clone(), neg],
                        src: e.src,
                    };
                    return self.bin_arith(&e2, "-", 12, false);
                }
            }
        }
        self.bin_arith(e, if e.op == Op::Add { "+" } else { "-" }, 12, false)
    }

    // ---------- statements ----------

    fn line(&mut self, s: String, addrs: &[u64]) {
        let mut t = String::with_capacity(self.indent * 4 + s.len());
        for _ in 0..self.indent {
            t.push_str("    ");
        }
        t.push_str(&s);
        self.lines.push((t, addrs.to_vec()));
    }

    fn label_name(&self, b: u32) -> String {
        let a = self
            .i
            .label_addrs
            .get(b as usize)
            .copied()
            .unwrap_or(b as u64);
        // Synthetic blocks share an address with a real one.
        let dup = self
            .i
            .label_addrs
            .iter()
            .enumerate()
            .any(|(k, x)| *x == a && (k as u32) < b);
        if dup {
            format!("L_{a:x}_{b}")
        } else {
            format!("L_{a:x}")
        }
    }

    fn compound(op: Op) -> Option<&'static str> {
        Some(match op {
            Op::Add | Op::FAdd => "+=",
            Op::Sub | Op::FSub => "-=",
            Op::Mul | Op::FMul => "*=",
            Op::FDiv => "/=",
            Op::And => "&=",
            Op::Or => "|=",
            Op::Xor => "^=",
            Op::Shl => "<<=",
            _ => return None,
        })
    }

    fn assign_text(&mut self, v: u32, e: &Expr) -> String {
        let name = self.vars[v as usize].name.clone();
        let decl =
            self.inline_decl.contains(&v) && matches!(self.vars[v as usize].kind, VarKind::Local);
        if decl && !self.declared.contains(&v) {
            self.declared.insert(v);
            let d = self.var_decl(&self.vars[v as usize]);
            let p = self.top(e);
            return format!("{d} = {}", p.paren(3));
        }
        if e.args.len() == 2 {
            if let Some(sym) = Pr::compound(e.op) {
                let lhs_first = e.args[0].op == Op::Var(v);
                let lhs_second = e.args[1].op == Op::Var(v) && e.op.is_commutative();
                if lhs_first || lhs_second {
                    let other = if lhs_first { &e.args[1] } else { &e.args[0] };
                    if matches!(e.op, Op::Add | Op::Sub) && other.ty.is_int() {
                        if let Some(c) = other.as_const() {
                            let sv = sext(c, other.ty.bits());
                            let sv = if e.op == Op::Sub {
                                sv.wrapping_neg()
                            } else {
                                sv
                            };
                            return match sv {
                                1 => format!("{name}++"),
                                -1 => format!("{name}--"),
                                k if k < 0 && k > -0x10000 => format!("{name} -= {}", -k),
                                _ => format!("{name} {sym} {}", self.top(other).paren(3)),
                            };
                        }
                    }
                    let hex =
                        matches!(e.op, Op::And | Op::Or | Op::Xor) && other.as_const().is_some();
                    let p = if hex {
                        self.int_lit(other.as_const().unwrap_or(0), other.ty, true)
                    } else {
                        self.top(other)
                    };
                    return format!("{name} {sym} {}", p.paren(3));
                }
            }
        }
        let p = self.top(e);
        format!("{name} = {}", p.paren(3))
    }

    fn simple(&mut self, n: &Node) -> Option<String> {
        Some(match &n.s {
            Stmt::Assign(v, e) => self.assign_text(*v, e),
            Stmt::Store(a, val) => {
                let lhs = self.mem(a, val.ty);
                // *p = *p + x  ->  *p += x
                if val.args.len() == 2 {
                    if let Some(sym) = Pr::compound(val.op) {
                        let is_self = |x: &Expr| x.op == Op::Load && x.args.first() == Some(a);
                        let (first, other) = if !is_self(&val.args[0])
                            && val.op.is_commutative()
                            && is_self(&val.args[1])
                        {
                            (&val.args[1], &val.args[0])
                        } else {
                            (&val.args[0], &val.args[1])
                        };
                        if is_self(first) {
                            if matches!(val.op, Op::Add | Op::Sub) && other.ty.is_int() {
                                if let Some(c) = other.as_const() {
                                    let sv = sext(c, other.ty.bits());
                                    let sv = if val.op == Op::Sub {
                                        sv.wrapping_neg()
                                    } else {
                                        sv
                                    };
                                    match sv {
                                        1 => return Some(format!("{}++", lhs.paren(16))),
                                        -1 => return Some(format!("{}--", lhs.paren(16))),
                                        k if k < 0 && k > -0x10000 => {
                                            return Some(format!("{} -= {}", lhs.s, -k))
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            let p = self.top(other);
                            return Some(format!("{} {sym} {}", lhs.s, p.paren(3)));
                        }
                    }
                }
                let p = self.top(val);
                format!("{} = {}", lhs.s, p.paren(3))
            }
            Stmt::Eval(e) => self.ex(e).s,
            Stmt::Break => "break".into(),
            Stmt::Continue => "continue".into(),
            Stmt::Goto(l) => format!("goto {}", self.label_name(*l)),
            Stmt::Return(None) => "return".into(),
            Stmt::Return(Some(e)) => {
                let p = self.top(e);
                format!("return {}", p.s)
            }
            Stmt::IndJump(e) => {
                let p = self.ex(e);
                format!("goto *{}", p.paren(15))
            }
            _ => return None,
        })
    }

    fn cond(&mut self, e: &Expr) -> String {
        self.ex(e).s
    }

    fn is_simple(n: &Node) -> bool {
        matches!(
            n.s,
            Stmt::Assign(..)
                | Stmt::Store(..)
                | Stmt::Eval(_)
                | Stmt::Break
                | Stmt::Continue
                | Stmt::Goto(_)
                | Stmt::Return(_)
                | Stmt::IndJump(_)
        )
    }

    /// Body of a control statement: braces unless it is one simple statement.
    fn body(&mut self, head: String, addrs: &[u64], body: &[Node], tail: Option<String>) {
        let visible: Vec<&Node> = body
            .iter()
            .filter(|n| {
                !matches!(n.s, Stmt::Unreachable)
                    && !(matches!(n.s, Stmt::Label(l) if !self.labels.contains(&l)))
            })
            .collect();
        if visible.len() == 1 && Pr::is_simple(visible[0]) && tail.is_none() {
            self.line(head, addrs);
            self.indent += 1;
            self.seq(body);
            self.indent -= 1;
            return;
        }
        self.line(format!("{head} {{"), addrs);
        self.indent += 1;
        self.seq(body);
        self.indent -= 1;
        match tail {
            Some(t) => self.line(format!("}} {t}"), addrs),
            None => self.line("}".into(), &[]),
        }
    }

    fn seq(&mut self, nodes: &[Node]) {
        for n in nodes {
            self.stmt(n);
        }
    }

    fn stmt(&mut self, n: &Node) {
        if let Some(s) = self.simple(n) {
            self.line(format!("{s};"), &n.addrs);
            return;
        }
        match &n.s {
            Stmt::Asm { text, ins, outs } => {
                let t = self
                    .i
                    .f
                    .strs
                    .get(*text as usize)
                    .cloned()
                    .unwrap_or_default();
                let mut s = format!("__asm(\"{}\"", t.replace('\\', "\\\\").replace('"', "\\\""));
                for (loc, e) in ins {
                    let p = self.ex(e);
                    s.push_str(&format!(
                        ", {} = {}",
                        loc_name(self.i.arch, self.i.f, *loc),
                        p.paren(3)
                    ));
                }
                s.push_str(");");
                self.line(s, &n.addrs);
                for (loc, v) in outs {
                    let name = self.vars[*v as usize].name.clone();
                    let reg = loc_name(self.i.arch, self.i.f, *loc);
                    if self.inline_decl.contains(v)
                        && !self.declared.contains(v)
                        && self.vars[*v as usize].kind == VarKind::Local
                    {
                        self.declared.insert(*v);
                        let d = self.var_decl(&self.vars[*v as usize]);
                        self.line(format!("{d} = {reg};"), &n.addrs);
                    } else {
                        self.line(format!("{name} = {reg};"), &n.addrs);
                    }
                }
            }
            Stmt::If(c, a, b) => {
                if b.is_empty() {
                    let head = format!("if ({})", self.cond(c));
                    self.body(head, &n.addrs, a, None);
                    return;
                }
                // if / else if / else chain, always braced.
                let (mut c, mut a, mut b): (&Expr, &[Node], &[Node]) = (c, a, b);
                let mut addrs: &[u64] = &n.addrs;
                let mut prefix = "if";
                loop {
                    let head = format!("{prefix} ({}) {{", self.cond(c));
                    self.line(head, addrs);
                    self.indent += 1;
                    self.seq(a);
                    self.indent -= 1;
                    if b.is_empty() {
                        self.line("}".into(), &[]);
                        break;
                    }
                    if b.len() == 1 {
                        if let Stmt::If(c2, a2, b2) = &b[0].s {
                            prefix = "} else if";
                            addrs = &b[0].addrs;
                            c = c2;
                            a = a2;
                            b = b2;
                            continue;
                        }
                    }
                    self.line("} else {".into(), &[]);
                    self.indent += 1;
                    self.seq(b);
                    self.indent -= 1;
                    self.line("}".into(), &[]);
                    break;
                }
            }
            Stmt::Loop(b) => self.body("while (1)".into(), &n.addrs, b, None),
            Stmt::While(c, b) => {
                let h = format!("while ({})", self.cond(c));
                self.body(h, &n.addrs, b, None);
            }
            Stmt::DoWhile(b, c) => {
                self.line("do {".into(), &[]);
                self.indent += 1;
                self.seq(b);
                self.indent -= 1;
                let t = format!("}} while ({});", self.cond(c));
                self.line(t, &n.addrs);
            }
            Stmt::DoStep(b, steps, c) => {
                let mut parts: Vec<String> = Vec::new();
                let mut addrs = n.addrs.clone();
                for st in steps {
                    if let Some(t) = self.simple(st) {
                        parts.push(t);
                    }
                    addrs.extend(st.addrs.iter().copied());
                }
                addrs.sort_unstable();
                addrs.dedup();
                match c {
                    Some(c) => {
                        parts.push(self.cond(c));
                        self.line("do {".into(), &[]);
                        self.indent += 1;
                        self.seq(b);
                        self.indent -= 1;
                        self.line(format!("}} while ({});", parts.join(", ")), &addrs);
                    }
                    None => self.body(format!("for (;; {})", parts.join(", ")), &addrs, b, None),
                }
            }
            Stmt::For(init, c, step, b) => {
                let i = match init {
                    Some(x) => self.simple(x).unwrap_or_default(),
                    None => String::new(),
                };
                let cs = self.cond(c);
                let st = match step {
                    Some(x) => self.simple(x).unwrap_or_default(),
                    None => String::new(),
                };
                let mut addrs = n.addrs.clone();
                if let Some(x) = init {
                    addrs.extend(x.addrs.iter().copied());
                }
                if let Some(x) = step {
                    addrs.extend(x.addrs.iter().copied());
                }
                addrs.sort_unstable();
                addrs.dedup();
                self.body(format!("for ({i}; {cs}; {st})"), &addrs, b, None);
            }
            Stmt::Switch(idx, arms) => {
                let p = self.ex(idx);
                self.line(format!("switch ({}) {{", p.s), &n.addrs);
                for arm in arms {
                    let mut cs = arm.cases.clone();
                    cs.sort_unstable();
                    for c in cs {
                        self.line(format!("case {c}:"), &[]);
                    }
                    if arm.default {
                        self.line("default:".into(), &[]);
                    }
                    self.indent += 1;
                    self.seq(&arm.body);
                    self.indent -= 1;
                }
                self.line("}".into(), &[]);
            }
            Stmt::Label(l) => {
                if self.labels.contains(l) {
                    let name = self.label_name(*l);
                    let save = self.indent;
                    self.indent = save.saturating_sub(1);
                    self.line(format!("{name}:"), &[]);
                    self.indent = save;
                }
            }
            _ => {}
        }
    }
}

pub(crate) fn print(i: &PrintInput) -> Printed {
    let mut pr = Pr {
        i,
        vars: Vec::new(),
        lines: Vec::new(),
        indent: 1,
        objs: BTreeMap::new(),
        used_dbg_stack: Vec::new(),
        inline_decl: HashSet::new(),
        declared: HashSet::new(),
        load_unsigned: false,
        labels: HashSet::new(),
        next_tmp: 1,
        warnings: Vec::new(),
    };
    pr.build_vars();
    let mut votes: HashMap<u32, i32> = HashMap::new();
    let mut first: HashMap<u32, bool> = HashMap::new();
    let mut order: Vec<u32> = Vec::new();
    pr.scan(i.body, &mut votes, &mut first, &mut order);
    // Names for what is still anonymous, signedness by use, unique names.
    let mut taken: HashMap<String, u32> = HashMap::new();
    for &v in &order {
        let vo = &mut pr.vars[v as usize];
        if vo.name.is_empty() {
            vo.name = format!("v{}", pr.next_tmp);
            pr.next_tmp += 1;
        }
        if vo.dty.is_none() && vo.kind != VarKind::Reg {
            if let Some(&n) = votes.get(&v) {
                if n < 0 {
                    vo.signed = false;
                }
            }
        }
        let cnt = taken.entry(vo.name.clone()).or_insert(0);
        *cnt += 1;
        if *cnt > 1 && !matches!(vo.kind, VarKind::Reg) {
            // Same source name for values that are live together.
            let base = vo.name.clone();
            let mut k = *cnt;
            loop {
                let cand = format!("{base}_{k}");
                if !taken.contains_key(&cand) {
                    vo.name = cand.clone();
                    taken.insert(cand, 1);
                    break;
                }
                k += 1;
            }
            if let VarKind::Param(_) = vo.kind {
                vo.kind = VarKind::Local;
            }
        }
    }
    // Body first (declarations depend on what the body mentions).
    let mut gt = Vec::new();
    crate::cleanup::goto_targets(i.body, &mut gt);
    let gotos = gt.len();
    pr.seq(i.body);
    let body_lines = std::mem::take(&mut pr.lines);

    // Signature.
    let types = i.types;
    let abi = abi(i.arch);
    let name = match i.info {
        Some(x) => x.name.clone(),
        None => pr.code_name(i.func_addr),
    };
    let ret_s = match i.info.and_then(|x| x.ret) {
        Some(t) => types.name_of(t),
        None => match (i.ret.ty, i.ret.vty) {
            (None, _) => "void".to_string(),
            (Some(Ty::VScal), Some(t)) => t.name(),
            (Some(t), _) => ty_name(t, true).to_string(),
        },
    };
    let mut params: Vec<String> = Vec::new();
    if let Some(info) = i.info {
        for p in &info.params {
            params.push(match p.ty {
                Some(t) => pr.declare(t, &p.name),
                None => format!("long {}", p.name),
            });
        }
        if info.variadic {
            params.push("...".into());
        }
    } else {
        let mut ps: Vec<(usize, u32)> = pr
            .vars
            .iter()
            .enumerate()
            .filter_map(|(id, v)| match v.kind {
                VarKind::Param(k) if v.used => Some((k, id as u32)),
                _ => None,
            })
            .collect();
        ps.sort_unstable();
        // Integer register parameters are contiguous from arg0 even when unused.
        let max_int = ps.iter().filter(|p| p.0 < 16).map(|p| p.0).max();
        if let Some(m) = max_int {
            for k in 0..=m {
                match ps.iter().find(|p| p.0 == k) {
                    Some(&(_, id)) => params.push(pr.var_decl(&pr.vars[id as usize])),
                    None => params.push(format!("long arg{k}")),
                }
            }
        }
        for &(_, id) in ps.iter().filter(|p| p.0 >= 16) {
            params.push(pr.var_decl(&pr.vars[id as usize]));
        }
        if params.is_empty() {
            params.push("void".into());
        }
    }
    let sig = if ret_s.ends_with('*') {
        format!("{ret_s}{name}({})", params.join(", "))
    } else {
        format!("{ret_s} {name}({})", params.join(", "))
    };
    let mut out: Vec<(String, Vec<u64>)> = Vec::with_capacity(body_lines.len() + 8);
    out.push((sig, vec![i.func_addr]));
    out.push(("{".into(), Vec::new()));
    // Declarations that could not go on a first assignment.
    let mut decls: Vec<String> = Vec::new();
    if let Some(d) = i.dbg {
        let mut used = pr.used_dbg_stack.clone();
        for v in &pr.vars {
            if let (VarKind::Sub(var), true) = (v.kind, v.used) {
                if !used.contains(&var) {
                    used.push(var);
                }
            }
        }
        used.sort_unstable();
        for var in used {
            let dv = &d.vars[var];
            if dv.param.is_some() {
                continue;
            }
            decls.push(match dv.ty {
                Some(t) => pr.declare(t, &dv.name),
                None => format!("long {}", dv.name),
            });
        }
    }
    for ((off, vk), o) in pr.objs.iter() {
        if !o.used || (*vk == 0 && *off >= abi.cfa_off) {
            continue;
        }
        let elem = if o.elem == Ty::Void { Ty::I64 } else { o.elem };
        if o.array {
            // The extent is not known without debug information.
            decls.push(format!("{} {}[]", ty_name(elem, true), o.name));
        } else {
            decls.push(format!("{} {}", ty_name(elem, true), o.name));
        }
    }
    for &v in &order {
        let vo = &pr.vars[v as usize];
        if vo.kind != VarKind::Local || pr.declared.contains(&v) {
            continue;
        }
        decls.push(pr.var_decl(vo));
    }
    for d in decls {
        out.push((format!("    {d};"), Vec::new()));
    }
    out.extend(body_lines);
    out.push(("}".into(), Vec::new()));
    // Trailing comments and the line map.
    let mut text = String::new();
    let mut lines: Vec<LineMap> = Vec::new();
    for (k, (s, addrs)) in out.iter().enumerate() {
        if k > 0 {
            text.push('\n');
        }
        text.push_str(s);
        if !addrs.is_empty() {
            let mut a = addrs.clone();
            a.sort_unstable();
            a.dedup();
            if k > 0 {
                let mut c = String::new();
                if i.opts.show_addrs {
                    c.push_str(&format!(" {:#x}", a[0]));
                }
                if i.opts.show_lines {
                    if let Some(l) = a.iter().find_map(|x| i.ctx.line_at(*x)) {
                        c.push_str(&format!(" L{l}"));
                    }
                }
                if !c.is_empty() {
                    text.push_str("  //");
                    text.push_str(&c);
                }
            }
            lines.push(LineMap {
                line: k as u32,
                addrs: a,
            });
        }
    }
    let mut warnings = std::mem::take(&mut pr.warnings);
    for v in &pr.vars {
        // The thread pointer and the global pointer are set once for the thread or the
        // program and read everywhere: `fs_base` and `gs_base` on x86-64, `tp` and `gp`
        // on RISC-V. Reading one of them is not a sign of anything missing.
        let fixed = v.name.ends_with("_base") || v.name == "tp" || v.name == "gp";
        // A register the callee has to preserve, whose entry value is only ever copied
        // away: that is the function saving it, as the prologue does. The copy shows
        // up as a statement when the place it is saved to is looked at through a
        // pointer (a frame address handed to an unwinder).
        const PRESERVED: [&str; 20] = [
            "rbx", "rbp", "r12", "r13", "r14", "r15", "ra", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9",
            "s10", "s11", "fp",
        ];
        let only_saved = PRESERVED.contains(&v.name.as_str()) && v.reads > 0 && v.reads == v.copies;
        if v.kind == VarKind::Reg && v.used && !fixed && !only_saved {
            warnings.push(format!(
                "reads register {} that this function never sets (left by a caller or a call)",
                v.name
            ));
        }
    }
    warnings.sort();
    warnings.dedup();
    Printed {
        text,
        lines,
        gotos,
        warnings,
    }
}
