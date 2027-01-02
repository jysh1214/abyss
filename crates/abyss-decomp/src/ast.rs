//! Expression trees and statements produced after leaving SSA form.

use crate::ir::*;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Expr {
    pub op: Op,
    pub ty: Ty,
    pub args: Vec<Expr>,
    /// Originating IR instruction (for call/intrinsic side tables), or NOV.
    pub src: V,
}

impl Expr {
    pub fn leaf(op: Op, ty: Ty) -> Expr {
        Expr {
            op,
            ty,
            args: Vec::new(),
            src: NOV,
        }
    }
    pub fn cst(v: u64, ty: Ty) -> Expr {
        Expr::leaf(
            Op::Const(
                v & if ty.bits() >= 64 || ty.bits() == 0 {
                    u64::MAX
                } else {
                    ty.mask()
                },
            ),
            ty,
        )
    }
    pub fn un(op: Op, ty: Ty, a: Expr) -> Expr {
        Expr {
            op,
            ty,
            args: vec![a],
            src: NOV,
        }
    }
    pub fn as_const(&self) -> Option<u64> {
        match self.op {
            Op::Const(c) | Op::Addr(c) => Some(c),
            _ => None,
        }
    }
    pub fn as_var(&self) -> Option<u32> {
        match self.op {
            Op::Var(v) => Some(v),
            _ => None,
        }
    }
    /// Does the expression mention variable `v`?
    pub fn mentions(&self, v: u32) -> bool {
        self.op == Op::Var(v) || self.op == Op::SetVar(v) || self.args.iter().any(|a| a.mentions(v))
    }
    /// Does evaluating the expression do something besides producing a value: a call, or
    /// an assignment? Such an expression may not be dropped, repeated or reordered.
    pub fn has_call(&self) -> bool {
        matches!(self.op, Op::Call | Op::IntrinSE(_) | Op::SetVar(_)) || self.args.iter().any(|a| a.has_call())
    }
    /// What is left of a condition whose outcome nobody needs: the part that does
    /// something. Of `f() == 0` that is `f()`.
    pub fn effects_only(self) -> Expr {
        let test = matches!(
            self.op,
            Op::Eq
                | Op::Ne
                | Op::Slt
                | Op::Sle
                | Op::Ult
                | Op::Ule
                | Op::LNot
                | Op::Not
                | Op::Zext
                | Op::Sext
                | Op::Trunc
        );
        if test && self.args.iter().filter(|a| a.has_call()).count() == 1 {
            let mut args = self.args;
            let i = args.iter().position(|a| a.has_call()).unwrap_or(0);
            return args.swap_remove(i).effects_only();
        }
        self
    }
    /// Logical negation, pushing the `!` into comparisons where that is exact.
    pub fn negate(self) -> Expr {
        let ty = Ty::I1;
        let int_args = self.args.first().map(|a| a.ty.is_int()).unwrap_or(false);
        match self.op {
            Op::LNot | Op::Not if self.ty == Ty::I1 => {
                let mut a = self.args;
                a.pop().unwrap_or_else(|| Expr::cst(0, ty))
            }
            Op::Const(c) if self.ty == Ty::I1 => Expr::cst((c & 1) ^ 1, ty),
            // The value of a sequence is that of its last part.
            Op::Seq if !self.args.is_empty() => {
                let mut args = self.args;
                let last = args.pop().map(|a| a.negate());
                args.extend(last);
                Expr {
                    op: Op::Seq,
                    ty,
                    args,
                    src: NOV,
                }
            }
            Op::Eq => Expr { op: Op::Ne, ..self },
            Op::Ne => Expr { op: Op::Eq, ..self },
            Op::Slt | Op::Sle | Op::Ult | Op::Ule if int_args => {
                let nop = match self.op {
                    Op::Slt => Op::Sle,
                    Op::Sle => Op::Slt,
                    Op::Ult => Op::Ule,
                    _ => Op::Ult,
                };
                let mut a = self.args;
                a.reverse();
                Expr {
                    op: nop,
                    ty,
                    args: a,
                    src: self.src,
                }
            }
            Op::LAnd | Op::LOr => {
                let nop = if self.op == Op::LAnd {
                    Op::LOr
                } else {
                    Op::LAnd
                };
                let args = self.args.into_iter().map(|a| a.negate()).collect();
                Expr {
                    op: nop,
                    ty,
                    args,
                    src: NOV,
                }
            }
            Op::And | Op::Or if self.ty == Ty::I1 => {
                let nop = if self.op == Op::And {
                    Op::LOr
                } else {
                    Op::LAnd
                };
                let args = self.args.into_iter().map(|a| a.negate()).collect();
                Expr {
                    op: nop,
                    ty,
                    args,
                    src: NOV,
                }
            }
            _ => Expr::un(Op::LNot, ty, self),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Arm {
    pub cases: Vec<u64>,
    pub default: bool,
    pub body: Vec<Node>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Stmt {
    Assign(u32, Expr),
    Store(Expr, Expr),
    Eval(Expr),
    Asm {
        text: u32,
        ins: Vec<(u32, Expr)>,
        outs: Vec<(u32, u32)>,
    },
    If(Expr, Vec<Node>, Vec<Node>),
    /// `while (1)`
    Loop(Vec<Node>),
    While(Expr, Vec<Node>),
    DoWhile(Vec<Node>, Expr),
    For(Option<Box<Node>>, Expr, Option<Box<Node>>, Vec<Node>),
    /// Loop whose `continue` runs the step statements and then tests the condition:
    /// `do { body } while (steps, cond);`, or `for (;; steps) { body }` without one.
    DoStep(Vec<Node>, Vec<Node>, Option<Expr>),
    Switch(Expr, Vec<Arm>),
    Break,
    Continue,
    Goto(u32),
    Label(u32),
    Return(Option<Expr>),
    IndJump(Expr),
    /// Execution does not continue here (after a trap or noreturn call).
    Unreachable,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Node {
    pub s: Stmt,
    pub addrs: Vec<u64>,
}

impl Node {
    pub fn new(s: Stmt, addrs: Vec<u64>) -> Node {
        Node { s, addrs }
    }
    /// Control cannot fall out of the end of this statement.
    pub fn diverges(&self) -> bool {
        match &self.s {
            Stmt::Break
            | Stmt::Continue
            | Stmt::Goto(_)
            | Stmt::Return(_)
            | Stmt::IndJump(_)
            | Stmt::Unreachable => true,
            Stmt::If(_, t, e) => seq_diverges(t) && seq_diverges(e),
            Stmt::Loop(b) => !has_break(b),
            Stmt::DoStep(b, _, None) => !has_break(b),
            _ => false,
        }
    }
}

pub(crate) fn seq_diverges(s: &[Node]) -> bool {
    s.last().map(|n| n.diverges()).unwrap_or(false)
}

/// Does the statement list contain a `break` that binds to the enclosing construct?
pub(crate) fn has_break(s: &[Node]) -> bool {
    s.iter().any(|n| match &n.s {
        Stmt::Break => true,
        Stmt::If(_, t, e) => has_break(t) || has_break(e),
        _ => false,
    })
}

pub(crate) fn has_continue(s: &[Node]) -> bool {
    s.iter().any(|n| match &n.s {
        Stmt::Continue => true,
        Stmt::If(_, t, e) => has_continue(t) || has_continue(e),
        Stmt::Switch(_, arms) => arms.iter().any(|a| has_continue(&a.body)),
        _ => false,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum LTerm {
    Jump(B),
    Cond(Expr, B, B),
    Switch(Expr, Vec<(u64, B)>, Option<B>),
    Ret(Option<Expr>),
    IndJump(Expr),
    Trap,
}

#[derive(Debug, Clone)]
pub(crate) struct LBlock {
    pub start: u64,
    pub stmts: Vec<Node>,
    pub term: LTerm,
    /// Address of the instruction ending the block.
    pub term_addr: u64,
    /// Addresses of the instructions behind the terminator (condition and branch).
    pub term_addrs: Vec<u64>,
}

impl LBlock {
    pub fn succs(&self) -> Vec<B> {
        match &self.term {
            LTerm::Jump(b) => vec![*b],
            LTerm::Cond(_, t, f) => {
                if t == f {
                    vec![*t]
                } else {
                    vec![*t, *f]
                }
            }
            LTerm::Switch(_, cases, d) => {
                let mut v: Vec<B> = Vec::new();
                for (_, b) in cases {
                    if !v.contains(b) {
                        v.push(*b);
                    }
                }
                if let Some(d) = d {
                    if !v.contains(d) {
                        v.push(*d);
                    }
                }
                v
            }
            _ => Vec::new(),
        }
    }
}
