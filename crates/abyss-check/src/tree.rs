//! The body of a function as the compiler plugin writes it: statements and expressions
//! with the types and declarations they refer to. `plugin/abyss_plugin.cpp` (at
//! `BodyWriter`) has the format; this is its reader.

use anyhow::{anyhow, bail, Result};
use serde_json::Value;

pub type TypeId = usize;
pub type DeclId = usize;

#[derive(Debug, Clone, PartialEq)]
pub enum Type {
    Int { bits: u32, signed: bool },
    Bool,
    Enum { bits: u32, signed: bool, name: String },
    Float { bits: u32 },
    Pointer { to: TypeId },
    Reference { to: TypeId },
    Array { of: TypeId, count: Option<u64> },
    /// `container` is what a class of the C++ library is (`vector`, `array`), with the
    /// type of its elements and, for `std::array`, how many there are.
    Record { name: String, bytes: Option<u64>, container: String, element: Option<TypeId>, count: Option<u64> },
    Void,
    Function,
    Other { bytes: Option<u64> },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DeclKind {
    Local,
    Param,
    Global,
    StaticLocal,
    Function,
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decl {
    pub name: String,
    pub kind: DeclKind,
    pub ty: TypeId,
    pub volatile: bool,
    pub constant: bool,
    /// The value of a constant the compiler could work out: `const int n = 10;`.
    pub value: Option<i128>,
}

/// Where a node is: the line and column of the place where its code was written, and
/// whether that code is what a macro expands to.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Pos {
    pub line: u32,
    pub col: u32,
    pub in_macro: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// A number the source writes, or an enumerator, which has its name as well.
    Int { pos: Pos, ty: TypeId, value: i128, name: Option<String> },
    Float { pos: Pos, ty: TypeId },
    /// A string literal: how many bytes it is with its terminator, and its text if short.
    Str { pos: Pos, ty: TypeId, bytes: u64, text: Option<String> },
    Null { pos: Pos, ty: TypeId },
    Ref { pos: Pos, ty: TypeId, decl: DeclId },
    /// `op` is `-`, `~`, `!`, `*`, `&`, `++x`, `x++`, `--x` or `x--`.
    Unary { pos: Pos, ty: TypeId, op: String, e: Box<Expr> },
    /// Arithmetic, comparison, logic, assignment (`=`, `+=`) and the comma.
    Binary { pos: Pos, ty: TypeId, op: String, l: Box<Expr>, r: Box<Expr> },
    Cond { pos: Pos, ty: TypeId, cond: Box<Expr>, then: Box<Expr>, other: Box<Expr> },
    /// `name` is the function when the call names one; `callee` the expression otherwise.
    Call { pos: Pos, ty: TypeId, name: Option<String>, args: Vec<Expr>, callee: Option<Box<Expr>>, noreturn: bool },
    /// `kind` is the compiler's name for the conversion: `LValueToRValue`, `IntegralCast`.
    Cast { pos: Pos, ty: TypeId, kind: String, explicit: bool, e: Box<Expr> },
    Index { pos: Pos, ty: TypeId, base: Box<Expr>, index: Box<Expr> },
    /// `last` says the member is the last one of its struct.
    Member { pos: Pos, ty: TypeId, base: Box<Expr>, field: String, arrow: bool, last: bool },
    SizeOf { pos: Pos, ty: TypeId, value: i128, of: TypeId, of_expr: bool },
    List { pos: Pos, ty: TypeId, items: Vec<Expr> },
    MemberCall { pos: Pos, ty: TypeId, method: String, object: Option<Box<Expr>>, args: Vec<Expr> },
    OpCall { pos: Pos, ty: TypeId, op: String, args: Vec<Expr> },
    Construct { pos: Pos, ty: TypeId, args: Vec<Expr> },
    New { pos: Pos, ty: TypeId, of: TypeId, count: Option<Box<Expr>>, array: bool },
    Delete { pos: Pos, ty: TypeId, e: Box<Expr>, array: bool },
    This { pos: Pos, ty: TypeId },
    /// Anything the tree has no kind for, by the compiler's name, with what is in it.
    Other { pos: Pos, ty: TypeId, what: String, children: Vec<Stmt> },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Block { pos: Pos, body: Vec<Stmt> },
    Decl { pos: Pos, decl: DeclId, init: Option<Expr> },
    If { pos: Pos, cond: Expr, then: Box<Stmt>, other: Option<Box<Stmt>> },
    While { pos: Pos, cond: Expr, body: Box<Stmt> },
    Do { pos: Pos, body: Box<Stmt>, cond: Expr },
    For { pos: Pos, init: Option<Box<Stmt>>, cond: Option<Expr>, inc: Option<Expr>, body: Box<Stmt> },
    Switch { pos: Pos, cond: Expr, body: Box<Stmt> },
    Case { pos: Pos, lo: Option<Expr>, hi: Option<Expr>, body: Box<Stmt> },
    Default { pos: Pos, body: Box<Stmt> },
    Break { pos: Pos },
    Continue { pos: Pos },
    Empty { pos: Pos },
    Return { pos: Pos, value: Option<Expr> },
    Goto { pos: Pos, label: String },
    Label { pos: Pos, name: String, body: Box<Stmt> },
    Expr(Expr),
    Other { pos: Pos, what: String, children: Vec<Stmt> },
}

/// A member of the class a constructor belongs to.
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    pub name: String,
    pub ty: TypeId,
    /// It has a value before the constructor's body runs: from the constructor's own
    /// list, or from an initializer written in the class.
    pub given: bool,
}

/// What a constructor is the constructor of.
#[derive(Debug, Clone, PartialEq)]
pub struct Ctor {
    pub class: String,
    pub union: bool,
    /// It hands the work to another constructor of the class.
    pub delegates: bool,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    /// The name the linker knows it by, and the one the source uses.
    pub name: String,
    pub display: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    /// Made from a template: what is always true here may not be for another type.
    pub template: bool,
    /// How many bytes a pointer takes on the machine the code is compiled for.
    pub pointer_bytes: u64,
    pub ctor: Option<Ctor>,
    pub body: Stmt,
    pub decls: Vec<Decl>,
    pub types: Vec<Type>,
}

impl Expr {
    pub fn pos(&self) -> Pos {
        match self {
            Expr::Int { pos, .. }
            | Expr::Float { pos, .. }
            | Expr::Str { pos, .. }
            | Expr::Null { pos, .. }
            | Expr::Ref { pos, .. }
            | Expr::Unary { pos, .. }
            | Expr::Binary { pos, .. }
            | Expr::Cond { pos, .. }
            | Expr::Call { pos, .. }
            | Expr::Cast { pos, .. }
            | Expr::Index { pos, .. }
            | Expr::Member { pos, .. }
            | Expr::SizeOf { pos, .. }
            | Expr::List { pos, .. }
            | Expr::MemberCall { pos, .. }
            | Expr::OpCall { pos, .. }
            | Expr::Construct { pos, .. }
            | Expr::New { pos, .. }
            | Expr::Delete { pos, .. }
            | Expr::This { pos, .. }
            | Expr::Other { pos, .. } => *pos,
        }
    }

    pub fn ty(&self) -> TypeId {
        match self {
            Expr::Int { ty, .. }
            | Expr::Float { ty, .. }
            | Expr::Str { ty, .. }
            | Expr::Null { ty, .. }
            | Expr::Ref { ty, .. }
            | Expr::Unary { ty, .. }
            | Expr::Binary { ty, .. }
            | Expr::Cond { ty, .. }
            | Expr::Call { ty, .. }
            | Expr::Cast { ty, .. }
            | Expr::Index { ty, .. }
            | Expr::Member { ty, .. }
            | Expr::SizeOf { ty, .. }
            | Expr::List { ty, .. }
            | Expr::MemberCall { ty, .. }
            | Expr::OpCall { ty, .. }
            | Expr::Construct { ty, .. }
            | Expr::New { ty, .. }
            | Expr::Delete { ty, .. }
            | Expr::This { ty, .. }
            | Expr::Other { ty, .. } => *ty,
        }
    }

    /// The expression under conversions that change neither the value nor what it
    /// refers to: the read of a variable, a cast to the same thing, a pointer cast.
    pub fn bare(&self) -> &Expr {
        match self {
            Expr::Cast { kind, e, .. } if matches!(kind.as_str(), "LValueToRValue" | "NoOp" | "BitCast") => e.bare(),
            other => other,
        }
    }

    /// True when both are the same expression as written: the same operators on the
    /// same names and numbers, wherever each of them stands in the file. Two `sizeof`
    /// are never the same: they can agree in value on one machine only.
    pub fn same(&self, other: &Expr) -> bool {
        fn all(a: &[Expr], b: &[Expr]) -> bool {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.same(y))
        }
        fn both(a: &Option<Box<Expr>>, b: &Option<Box<Expr>>) -> bool {
            match (a, b) {
                (Some(x), Some(y)) => x.same(y),
                (None, None) => true,
                _ => false,
            }
        }
        use Expr::*;
        match (self, other) {
            (Int { value: a, name: m, ty: t, .. }, Int { value: b, name: n, ty: u, .. }) => a == b && m == n && t == u,
            (Str { text: Some(a), bytes: m, .. }, Str { text: Some(b), bytes: n, .. }) => a == b && m == n,
            (Null { .. }, Null { .. }) | (This { .. }, This { .. }) => true,
            (Ref { decl: a, .. }, Ref { decl: b, .. }) => a == b,
            (Unary { op: a, e: x, .. }, Unary { op: b, e: y, .. }) => a == b && x.same(y),
            (Binary { op: a, l: p, r: q, .. }, Binary { op: b, l: x, r: y, .. }) => a == b && p.same(x) && q.same(y),
            (Cond { cond: a, then: b, other: c, .. }, Cond { cond: x, then: y, other: z, .. }) => a.same(x) && b.same(y) && c.same(z),
            (Call { name: a, args: p, callee: c, .. }, Call { name: b, args: q, callee: d, .. }) => a == b && all(p, q) && both(c, d),
            (Cast { kind: a, ty: t, e: x, .. }, Cast { kind: b, ty: u, e: y, .. }) => a == b && t == u && x.same(y),
            (Index { base: a, index: i, .. }, Index { base: b, index: j, .. }) => a.same(b) && i.same(j),
            (Member { base: a, field: m, arrow: p, .. }, Member { base: b, field: n, arrow: q, .. }) => m == n && p == q && a.same(b),
            (List { items: a, .. }, List { items: b, .. }) | (Construct { args: a, ty: _, .. }, Construct { args: b, .. }) => all(a, b) && self.ty() == other.ty(),
            (MemberCall { method: m, object: a, args: p, .. }, MemberCall { method: n, object: b, args: q, .. }) => m == n && both(a, b) && all(p, q),
            (OpCall { op: m, args: p, .. }, OpCall { op: n, args: q, .. }) => m == n && all(p, q),
            (New { of: a, count: c, array: m, .. }, New { of: b, count: d, array: n, .. }) => a == b && m == n && both(c, d),
            (Delete { e: a, array: m, .. }, Delete { e: b, array: n, .. }) => m == n && a.same(b),
            (Other { what: a, children: p, .. }, Other { what: b, children: q, .. }) => {
                a == b && a != "lambda" && !p.is_empty() && p.len() == q.len() && p.iter().zip(q).all(|(x, y)| x.same(y))
            }
            _ => false,
        }
    }

    /// True when evaluating it twice gives the same thing twice and changes nothing:
    /// names, numbers and operators on them, with no call, no assignment, no `++`.
    pub fn pure(&self, f: &Function) -> bool {
        match self {
            Expr::Int { .. } | Expr::Float { .. } | Expr::Str { .. } | Expr::Null { .. } | Expr::This { .. } | Expr::SizeOf { .. } => true,
            Expr::Ref { decl, .. } => f.decls.get(*decl).is_some_and(|d| !d.volatile),
            Expr::Unary { op, e, .. } => !op.contains("++") && !op.contains("--") && e.pure(f),
            Expr::Binary { op, l, r, .. } => {
                let assigns = op == "=" || (op.ends_with('=') && !matches!(op.as_str(), "==" | "!=" | "<=" | ">="));
                !assigns && l.pure(f) && r.pure(f)
            }
            Expr::Cond { cond, then, other, .. } => cond.pure(f) && then.pure(f) && other.pure(f),
            Expr::Cast { e, .. } => e.pure(f),
            Expr::Index { base, index, .. } => base.pure(f) && index.pure(f),
            Expr::Member { base, .. } => base.pure(f),
            _ => false,
        }
    }

    /// True when any part of it is what a macro expands to.
    pub fn from_macro(&self) -> bool {
        if self.pos().in_macro {
            return true;
        }
        match self {
            Expr::Other { children, .. } => children.iter().any(Stmt::from_macro),
            other => other.children().iter().any(|e| e.from_macro()),
        }
    }

    /// Every expression directly inside this one, in the order it is evaluated.
    pub fn children(&self) -> Vec<&Expr> {
        match self {
            Expr::Unary { e, .. } | Expr::Cast { e, .. } | Expr::Delete { e, .. } => vec![e],
            Expr::Binary { l, r, .. } => vec![l, r],
            Expr::Cond { cond, then, other, .. } => vec![cond, then, other],
            Expr::Call { args, callee, .. } => callee.iter().map(|c| &**c).chain(args.iter()).collect(),
            Expr::Index { base, index, .. } => vec![base, index],
            Expr::Member { base, .. } => vec![base],
            Expr::List { items, .. } => items.iter().collect(),
            Expr::MemberCall { object, args, .. } => object.iter().map(|o| &**o).chain(args.iter()).collect(),
            Expr::OpCall { args, .. } | Expr::Construct { args, .. } => args.iter().collect(),
            Expr::New { count, .. } => count.iter().map(|c| &**c).collect(),
            _ => Vec::new(),
        }
    }
}

impl Stmt {
    pub fn pos(&self) -> Pos {
        match self {
            Stmt::Block { pos, .. }
            | Stmt::Decl { pos, .. }
            | Stmt::If { pos, .. }
            | Stmt::While { pos, .. }
            | Stmt::Do { pos, .. }
            | Stmt::For { pos, .. }
            | Stmt::Switch { pos, .. }
            | Stmt::Case { pos, .. }
            | Stmt::Default { pos, .. }
            | Stmt::Break { pos }
            | Stmt::Continue { pos }
            | Stmt::Empty { pos }
            | Stmt::Return { pos, .. }
            | Stmt::Goto { pos, .. }
            | Stmt::Label { pos, .. }
            | Stmt::Other { pos, .. } => *pos,
            Stmt::Expr(e) => e.pos(),
        }
    }

    /// True when both are the same statement as written; see [`Expr::same`]. A
    /// statement that declares something is the same as no other.
    pub fn same(&self, other: &Stmt) -> bool {
        fn all(a: &[Stmt], b: &[Stmt]) -> bool {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.same(y))
        }
        fn both(a: &Option<crate::tree::Expr>, b: &Option<crate::tree::Expr>) -> bool {
            match (a, b) {
                (Some(x), Some(y)) => x.same(y),
                (None, None) => true,
                _ => false,
            }
        }
        fn either(a: &Option<Box<Stmt>>, b: &Option<Box<Stmt>>) -> bool {
            match (a, b) {
                (Some(x), Some(y)) => x.same(y),
                (None, None) => true,
                _ => false,
            }
        }
        use Stmt::*;
        match (self, other) {
            (Block { body: a, .. }, Block { body: b, .. }) => all(a, b),
            (If { cond: a, then: p, other: q, .. }, If { cond: b, then: x, other: y, .. }) => a.same(b) && p.same(x) && either(q, y),
            (While { cond: a, body: p, .. }, While { cond: b, body: q, .. }) | (Do { cond: a, body: p, .. }, Do { cond: b, body: q, .. }) => a.same(b) && p.same(q),
            (Switch { cond: a, body: p, .. }, Switch { cond: b, body: q, .. }) => a.same(b) && p.same(q),
            (For { init: None, cond: a, inc: c, body: p, .. }, For { init: None, cond: b, inc: d, body: q, .. }) => both(a, b) && both(c, d) && p.same(q),
            (Case { lo: a, hi: c, body: p, .. }, Case { lo: b, hi: d, body: q, .. }) => both(a, b) && both(c, d) && p.same(q),
            (Default { body: a, .. }, Default { body: b, .. }) => a.same(b),
            (Break { .. }, Break { .. }) | (Continue { .. }, Continue { .. }) | (Empty { .. }, Empty { .. }) => true,
            (Return { value: a, .. }, Return { value: b, .. }) => both(a, b),
            (Goto { label: a, .. }, Goto { label: b, .. }) => a == b,
            (Expr(a), Expr(b)) => a.same(b),
            _ => false,
        }
    }

    /// True when any part of it is what a macro expands to.
    pub fn from_macro(&self) -> bool {
        if self.pos().in_macro {
            return true;
        }
        match self {
            Stmt::Block { body, .. } | Stmt::Other { children: body, .. } => body.iter().any(Stmt::from_macro),
            Stmt::Decl { init, .. } => init.as_ref().is_some_and(|e| e.from_macro()),
            Stmt::If { cond, then, other, .. } => cond.from_macro() || then.from_macro() || other.as_ref().is_some_and(|s| s.from_macro()),
            Stmt::While { cond, body, .. } | Stmt::Do { body, cond, .. } | Stmt::Switch { cond, body, .. } => cond.from_macro() || body.from_macro(),
            Stmt::For { init, cond, inc, body, .. } => {
                init.as_ref().is_some_and(|s| s.from_macro())
                    || cond.as_ref().is_some_and(|e| e.from_macro())
                    || inc.as_ref().is_some_and(|e| e.from_macro())
                    || body.from_macro()
            }
            Stmt::Case { lo, hi, body, .. } => lo.as_ref().is_some_and(|e| e.from_macro()) || hi.as_ref().is_some_and(|e| e.from_macro()) || body.from_macro(),
            Stmt::Default { body, .. } | Stmt::Label { body, .. } => body.from_macro(),
            Stmt::Return { value, .. } => value.as_ref().is_some_and(|e| e.from_macro()),
            Stmt::Expr(e) => e.from_macro(),
            Stmt::Break { .. } | Stmt::Continue { .. } | Stmt::Empty { .. } | Stmt::Goto { .. } => false,
        }
    }
}

impl Function {
    pub fn ty(&self, id: TypeId) -> &Type {
        const UNKNOWN: Type = Type::Other { bytes: None };
        self.types.get(id).unwrap_or(&UNKNOWN)
    }

    /// The type with references looked through: what an expression of it denotes.
    pub fn value_ty(&self, id: TypeId) -> &Type {
        match self.ty(id) {
            Type::Reference { to } => self.ty(*to),
            other => other,
        }
    }

    /// How many bytes an object of the type takes, where that is known.
    pub fn size_of(&self, id: TypeId) -> Option<u64> {
        match self.ty(id) {
            Type::Int { bits, .. } | Type::Enum { bits, .. } | Type::Float { bits } => Some(u64::from(*bits).div_ceil(8)),
            Type::Bool => Some(1),
            Type::Pointer { .. } => Some(self.pointer_bytes),
            Type::Array { of, count } => Some(self.size_of(*of)? * (*count)?),
            Type::Record { bytes, .. } | Type::Other { bytes } => *bytes,
            Type::Reference { .. } | Type::Void | Type::Function => None,
        }
    }

    /// The type a pointer or an array has its elements in.
    pub fn element(&self, id: TypeId) -> Option<TypeId> {
        match self.value_ty(id) {
            Type::Pointer { to } => Some(*to),
            Type::Array { of, .. } => Some(*of),
            _ => None,
        }
    }

    /// The range of an integer type: `(min, max)`.
    pub fn int_range(&self, id: TypeId) -> Option<(i128, i128)> {
        match self.value_ty(id) {
            Type::Int { bits, signed } | Type::Enum { bits, signed, .. } if *bits >= 1 && *bits <= 64 => Some(if *signed {
                (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
            } else {
                (0, (1i128 << bits) - 1)
            }),
            Type::Bool => Some((0, 1)),
            _ => None,
        }
    }

    /// The expression the way the source writes it, where that is short enough to put
    /// in a message: names, numbers, members, subscripts and operators on them.
    pub fn show(&self, e: &Expr) -> Option<String> {
        self.shown(e, false)
    }

    fn shown(&self, e: &Expr, inside: bool) -> Option<String> {
        let text = match e {
            Expr::Ref { decl, .. } => self.decls.get(*decl).map(|d| d.name.clone()).filter(|name| !name.is_empty())?,
            Expr::Int { name: Some(name), .. } => name.clone(),
            Expr::Int { value, .. } => value.to_string(),
            Expr::This { .. } => "this".to_string(),
            // A conversion the compiler put there is not something the source says.
            Expr::Cast { explicit: false, e, .. } => return self.shown(e, inside),
            Expr::Member { base, field, arrow, .. } => match &**base {
                Expr::This { .. } => field.clone(),
                base => format!("{}{}{field}", self.shown(base, true)?, if *arrow { "->" } else { "." }),
            },
            Expr::Index { base, index, .. } => format!("{}[{}]", self.shown(base, true)?, self.shown(index, false)?),
            Expr::Unary { op, e, .. } if matches!(op.as_str(), "*" | "&" | "-" | "!" | "~") => format!("{op}{}", self.shown(e, true)?),
            Expr::Binary { op, l, r, .. } if op != "," => {
                let text = format!("{} {op} {}", self.shown(l, true)?, self.shown(r, true)?);
                if inside {
                    format!("({text})")
                } else {
                    text
                }
            }
            _ => return None,
        };
        (text.len() <= 60).then_some(text)
    }

    /// How the source would write the type, as far as a message needs it.
    pub fn type_name(&self, id: TypeId) -> String {
        match self.ty(id) {
            Type::Int { bits, signed } => match (bits, signed) {
                (8, true) => "char".into(),
                (8, false) => "unsigned char".into(),
                (16, true) => "short".into(),
                (16, false) => "unsigned short".into(),
                (32, true) => "int".into(),
                (32, false) => "unsigned int".into(),
                (64, true) => "long".into(),
                (64, false) => "unsigned long".into(),
                (bits, true) => format!("a signed type of {bits} bits"),
                (bits, false) => format!("an unsigned type of {bits} bits"),
            },
            Type::Bool => "bool".into(),
            Type::Enum { name, .. } => name.clone(),
            Type::Float { bits: 32 } => "float".into(),
            Type::Float { .. } => "double".into(),
            Type::Pointer { to } => format!("{} *", self.type_name(*to)),
            Type::Reference { to } => format!("{} &", self.type_name(*to)),
            Type::Array { of, count: Some(n) } => format!("{}[{n}]", self.type_name(*of)),
            Type::Array { of, count: None } => format!("{}[]", self.type_name(*of)),
            Type::Record { name, .. } => name.clone(),
            Type::Void => "void".into(),
            Type::Function => "a function".into(),
            Type::Other { .. } => "a value".into(),
        }
    }
}

fn int(v: &Value) -> Result<i128> {
    match v {
        Value::Number(n) => n.as_i64().map(i128::from).or_else(|| n.as_u64().map(i128::from)).ok_or_else(|| anyhow!("not an integer: {n}")),
        Value::String(s) => s.parse::<i128>().map_err(|_| anyhow!("not an integer: {s}")),
        other => bail!("expected a number, found {other}"),
    }
}

fn text(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| anyhow!("expected a string, found {v}"))
}

fn list(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().ok_or_else(|| anyhow!("expected a list, found {v}"))
}

fn optional(v: i128) -> Option<u64> {
    u64::try_from(v).ok()
}

fn type_of(v: &Value) -> Result<Type> {
    let a = list(v)?;
    let at = |i: usize| a.get(i).ok_or_else(|| anyhow!("a type with too few parts: {v}"));
    Ok(match text(at(0)?)? {
        "i" => Type::Int { bits: int(at(1)?)? as u32, signed: int(at(2)?)? != 0 },
        "b" => Type::Bool,
        "e" => Type::Enum { bits: int(at(1)?)? as u32, signed: int(at(2)?)? != 0, name: text(at(3)?)?.to_string() },
        "f" => Type::Float { bits: int(at(1)?)? as u32 },
        "p" => Type::Pointer { to: int(at(1)?)? as usize },
        "l" => Type::Reference { to: int(at(1)?)? as usize },
        "a" => Type::Array { of: int(at(1)?)? as usize, count: optional(int(at(2)?)?) },
        "r" => Type::Record {
            name: text(at(1)?)?.to_string(),
            bytes: optional(int(at(2)?)?),
            container: text(at(3)?)?.to_string(),
            element: optional(int(at(4)?)?).map(|t| t as usize),
            count: optional(int(at(5)?)?),
        },
        "v" => Type::Void,
        "n" => Type::Function,
        "x" => Type::Other { bytes: a.get(1).and_then(|b| int(b).ok()).and_then(optional) },
        other => bail!("unknown kind of type `{other}`"),
    })
}

fn decl_of(v: &Value) -> Result<Decl> {
    let a = list(v)?;
    let at = |i: usize| a.get(i).ok_or_else(|| anyhow!("a declaration with too few parts: {v}"));
    let flags = int(at(3)?)?;
    Ok(Decl {
        name: text(at(0)?)?.to_string(),
        kind: match text(at(1)?)? {
            "l" => DeclKind::Local,
            "p" => DeclKind::Param,
            "g" => DeclKind::Global,
            "s" => DeclKind::StaticLocal,
            "f" => DeclKind::Function,
            _ => DeclKind::Other,
        },
        ty: int(at(2)?)? as usize,
        volatile: flags & 1 != 0,
        constant: flags & 2 != 0,
        value: a.get(4).filter(|v| !v.is_null()).map(int).transpose()?,
    })
}

struct Parts<'a> {
    kind: &'a str,
    pos: Pos,
    rest: &'a [Value],
}

fn parts(v: &Value) -> Result<Parts<'_>> {
    let a = list(v)?;
    if a.len() < 3 {
        bail!("a node with too few parts: {v}");
    }
    let col = int(&a[2])?;
    Ok(Parts {
        kind: text(&a[0])?,
        pos: Pos { line: int(&a[1])? as u32, col: col.unsigned_abs() as u32, in_macro: col < 0 },
        rest: &a[3..],
    })
}

fn part<'a>(p: &Parts<'a>, i: usize) -> Result<&'a Value> {
    p.rest.get(i).ok_or_else(|| anyhow!("a `{}` node with too few parts", p.kind))
}

fn maybe<T>(v: &Value, read: impl FnOnce(&Value) -> Result<T>) -> Result<Option<T>> {
    if v.is_null() {
        Ok(None)
    } else {
        read(v).map(Some)
    }
}

fn exprs(v: &Value) -> Result<Vec<Expr>> {
    list(v)?.iter().map(expr_of).collect()
}

fn stmts(v: &Value) -> Result<Vec<Stmt>> {
    list(v)?.iter().map(stmt_of).collect()
}

fn boxed(v: &Value) -> Result<Box<Expr>> {
    expr_of(v).map(Box::new)
}

pub fn expr_of(v: &Value) -> Result<Expr> {
    let p = parts(v)?;
    let pos = p.pos;
    let ty = int(part(&p, 0)?)? as usize;
    let at = |i: usize| part(&p, i + 1);
    Ok(match p.kind {
        "i" => Expr::Int { pos, ty, value: int(at(0)?)?, name: p.rest.get(2).and_then(Value::as_str).map(str::to_string) },
        "f" => Expr::Float { pos, ty },
        "s" => Expr::Str { pos, ty, bytes: int(at(0)?)? as u64, text: at(1)?.as_str().map(str::to_string) },
        "n" => Expr::Null { pos, ty },
        "r" => Expr::Ref { pos, ty, decl: int(at(0)?)? as usize },
        "u" => Expr::Unary { pos, ty, op: text(at(0)?)?.to_string(), e: boxed(at(1)?)? },
        "b" => Expr::Binary { pos, ty, op: text(at(0)?)?.to_string(), l: boxed(at(1)?)?, r: boxed(at(2)?)? },
        "q" => Expr::Cond { pos, ty, cond: boxed(at(0)?)?, then: boxed(at(1)?)?, other: boxed(at(2)?)? },
        "c" => Expr::Call {
            pos,
            ty,
            name: at(0)?.as_str().map(str::to_string),
            args: exprs(at(1)?)?,
            callee: maybe(at(2)?, boxed)?,
            noreturn: int(at(3)?)? != 0,
        },
        "t" => Expr::Cast { pos, ty, kind: text(at(0)?)?.to_string(), explicit: int(at(1)?)? != 0, e: boxed(at(2)?)? },
        "x" => Expr::Index { pos, ty, base: boxed(at(0)?)?, index: boxed(at(1)?)? },
        "m" => Expr::Member {
            pos,
            ty,
            base: boxed(at(0)?)?,
            field: text(at(1)?)?.to_string(),
            arrow: int(at(2)?)? != 0,
            last: int(at(3)?)? != 0,
        },
        "z" => Expr::SizeOf { pos, ty, value: int(at(0)?)?, of: int(at(1)?)? as usize, of_expr: int(at(2)?)? != 0 },
        "l" => Expr::List { pos, ty, items: exprs(at(0)?)? },
        "mc" => Expr::MemberCall { pos, ty, method: text(at(0)?)?.to_string(), object: maybe(at(1)?, boxed)?, args: exprs(at(2)?)? },
        "oc" => Expr::OpCall { pos, ty, op: text(at(0)?)?.to_string(), args: exprs(at(1)?)? },
        "ct" => Expr::Construct { pos, ty, args: exprs(at(0)?)? },
        "nw" => Expr::New { pos, ty, of: int(at(0)?)? as usize, count: maybe(at(1)?, boxed)?, array: int(at(2)?)? != 0 },
        "dl" => Expr::Delete { pos, ty, e: boxed(at(0)?)?, array: int(at(1)?)? != 0 },
        "th" => Expr::This { pos, ty },
        "o" => Expr::Other { pos, ty, what: text(at(0)?)?.to_string(), children: stmts(at(1)?)? },
        other => bail!("unknown kind of expression `{other}`"),
    })
}

pub fn stmt_of(v: &Value) -> Result<Stmt> {
    let p = parts(v)?;
    let pos = p.pos;
    let at = |i: usize| part(&p, i);
    let sub = |i: usize| -> Result<Box<Stmt>> { Ok(Box::new(stmt_of(at(i)?)?)) };
    Ok(match p.kind {
        "B" => Stmt::Block { pos, body: stmts(at(0)?)? },
        "D" => Stmt::Decl { pos, decl: int(at(0)?)? as usize, init: maybe(at(1)?, expr_of)? },
        "I" => Stmt::If { pos, cond: expr_of(at(0)?)?, then: sub(1)?, other: maybe(at(2)?, |v| stmt_of(v).map(Box::new))? },
        "W" => Stmt::While { pos, cond: expr_of(at(0)?)?, body: sub(1)? },
        "O" => Stmt::Do { pos, body: sub(0)?, cond: expr_of(at(1)?)? },
        "F" => Stmt::For {
            pos,
            init: maybe(at(0)?, |v| stmt_of(v).map(Box::new))?,
            cond: maybe(at(1)?, expr_of)?,
            inc: maybe(at(2)?, expr_of)?,
            body: match at(3)? {
                Value::Null => Box::new(Stmt::Empty { pos }),
                v => Box::new(stmt_of(v)?),
            },
        },
        "S" => Stmt::Switch { pos, cond: expr_of(at(0)?)?, body: sub(1)? },
        "C" => Stmt::Case { pos, lo: maybe(at(0)?, expr_of)?, hi: maybe(at(1)?, expr_of)?, body: sub(2)? },
        "E" => Stmt::Default { pos, body: sub(0)? },
        "K" => Stmt::Break { pos },
        "N" => Stmt::Continue { pos },
        "Z" => Stmt::Empty { pos },
        "R" => Stmt::Return { pos, value: maybe(at(0)?, expr_of)? },
        "G" => Stmt::Goto { pos, label: text(at(0)?)?.to_string() },
        "L" => Stmt::Label { pos, name: text(at(0)?)?.to_string(), body: sub(1)? },
        "X" => Stmt::Other { pos, what: text(at(0)?)?.to_string(), children: stmts(at(1)?)? },
        _ => Stmt::Expr(expr_of(v)?),
    })
}

fn ctor_of(v: &Value) -> Result<Ctor> {
    let flag = |name: &str| v.get(name).and_then(Value::as_bool).unwrap_or(false);
    let fields = v.get("fields").map(list).transpose()?.map(|fields| {
        fields
            .iter()
            .map(|field| {
                let a = list(field)?;
                let at = |i: usize| a.get(i).ok_or_else(|| anyhow!("a member with too few parts: {field}"));
                Ok(Field { name: text(at(0)?)?.to_string(), ty: int(at(1)?)? as usize, given: int(at(2)?)? != 0 })
            })
            .collect::<Result<Vec<_>>>()
    });
    Ok(Ctor {
        class: v.get("class").and_then(Value::as_str).unwrap_or("").to_string(),
        union: flag("union"),
        delegates: flag("delegates"),
        fields: fields.transpose()?.unwrap_or_default(),
    })
}

/// One `body` record of the plugin.
pub fn function_of(v: &Value) -> Result<Function> {
    let field = |name: &str| v.get(name).ok_or_else(|| anyhow!("a body without `{name}`"));
    Ok(Function {
        name: text(field("name")?)?.to_string(),
        display: v.get("display").and_then(Value::as_str).unwrap_or("").to_string(),
        file: v.get("file").and_then(Value::as_str).unwrap_or("").to_string(),
        line: v.get("line").and_then(Value::as_u64).unwrap_or(0) as u32,
        col: v.get("col").and_then(Value::as_u64).unwrap_or(0) as u32,
        template: v.get("tmpl").and_then(Value::as_bool).unwrap_or(false),
        pointer_bytes: v.get("ptr").and_then(Value::as_u64).unwrap_or(64).div_ceil(8),
        ctor: match v.get("ctor") {
            Some(ctor) if !ctor.is_null() => Some(ctor_of(ctor)?),
            _ => None,
        },
        body: match field("tree")? {
            Value::Null => Stmt::Empty { pos: Pos::default() },
            tree => stmt_of(tree)?,
        },
        decls: list(field("decls")?)?.iter().map(decl_of).collect::<Result<_>>()?,
        types: list(field("types")?)?.iter().map(type_of).collect::<Result<_>>()?,
    })
}
