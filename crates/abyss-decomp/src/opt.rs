//! SSA-level simplification: constant folding, algebraic identities, condition-code
//! resolution, width narrowing and dead code elimination.

use crate::ir::*;
use std::collections::HashMap;

pub(crate) fn fold_bin(op: Op, ty: Ty, a: u64, b: u64) -> Option<u64> {
    let bits = ty.bits();
    if bits == 0 || bits > 64 {
        return None;
    }
    let m = ty.mask();
    let (a, b) = (a & m, b & m);
    let (sa, sb) = (sext(a, bits), sext(b, bits));
    let r = match op {
        Op::Add => a.wrapping_add(b),
        Op::Sub => a.wrapping_sub(b),
        Op::Mul => a.wrapping_mul(b),
        Op::And => a & b,
        Op::Or => a | b,
        Op::Xor => a ^ b,
        Op::Shl => {
            if b >= bits as u64 {
                return None;
            }
            a << b
        }
        Op::LShr => {
            if b >= bits as u64 {
                return None;
            }
            a >> b
        }
        Op::AShr => {
            if b >= bits as u64 {
                return None;
            }
            (sa >> b) as u64
        }
        Op::UDiv => {
            if b == 0 {
                return None;
            }
            a / b
        }
        Op::URem => {
            if b == 0 {
                return None;
            }
            a % b
        }
        Op::SDiv => {
            if b == 0 {
                return None;
            }
            sa.wrapping_div(sb) as u64
        }
        Op::SRem => {
            if b == 0 {
                return None;
            }
            sa.wrapping_rem(sb) as u64
        }
        Op::Eq => (a == b) as u64,
        Op::Ne => (a != b) as u64,
        Op::Slt => (sa < sb) as u64,
        Op::Sle => (sa <= sb) as u64,
        Op::Ult => (a < b) as u64,
        Op::Ule => (a <= b) as u64,
        _ => return None,
    };
    Some(r)
}

/// Linear form of an address-like value: `c + Σ coeff·value`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Lin {
    pub c: i64,
    /// Constant part came from an `Addr` or `StackAddr`.
    pub base_addr: bool,
    pub stack: Option<i64>,
    /// How many times the length of a RISC-V vector register in bytes (`vlenb`, the
    /// same wherever it is read) is part of the value.
    pub vlenb: i64,
    pub terms: Vec<(V, i64)>,
}

/// `v` as a place in the frame: (offset from the entry stack pointer, multiple of the
/// length of a vector register on top of it). RISC-V frames that hold vectors are
/// laid out in both.
pub(crate) fn frame_address(f: &Func, v: V) -> Option<(i64, i64)> {
    let lin = linear(f, v);
    let base = lin.stack?;
    lin.terms.is_empty().then_some((base.wrapping_add(lin.c), lin.vlenb))
}

pub(crate) fn linear(f: &Func, v: V) -> Lin {
    let mut l = Lin::default();
    lin_rec(f, v, 1, &mut l, 0);
    l
}

fn lin_rec(f: &Func, v: V, k: i64, l: &mut Lin, depth: u32) {
    let add_term = |l: &mut Lin, v: V, k: i64| {
        if let Some(t) = l.terms.iter_mut().find(|t| t.0 == v) {
            t.1 = t.1.wrapping_add(k);
        } else {
            l.terms.push((v, k));
        }
    };
    if depth > 12 || f.ty(v) != Ty::I64 {
        add_term(l, v, k);
        return;
    }
    match f.op(v) {
        Op::Const(c) => l.c = l.c.wrapping_add((c as i64).wrapping_mul(k)),
        Op::Addr(c) => {
            l.c = l.c.wrapping_add((c as i64).wrapping_mul(k));
            if k == 1 {
                l.base_addr = true;
            }
        }
        Op::StackAddr(o) if k == 1 && l.stack.is_none() => l.stack = Some(o),
        Op::VStackAddr(o, n) if k == 1 && l.stack.is_none() => {
            l.stack = Some(o as i64);
            l.vlenb = l.vlenb.wrapping_add(n as i64);
        }
        Op::Intrin(n) if f.strs[n as usize] == crate::lift_rv::VLENB => l.vlenb = l.vlenb.wrapping_add(k),
        Op::Add => {
            lin_rec(f, f.arg(v, 0), k, l, depth + 1);
            lin_rec(f, f.arg(v, 1), k, l, depth + 1);
        }
        Op::Sub => {
            lin_rec(f, f.arg(v, 0), k, l, depth + 1);
            lin_rec(f, f.arg(v, 1), k.wrapping_neg(), l, depth + 1);
        }
        Op::Neg => lin_rec(f, f.arg(v, 0), k.wrapping_neg(), l, depth + 1),
        Op::Mul => match f.cst(f.arg(v, 1)) {
            Some(c) => lin_rec(f, f.arg(v, 0), k.wrapping_mul(c as i64), l, depth + 1),
            None => add_term(l, v, k),
        },
        Op::Shl => match f.cst(f.arg(v, 1)) {
            Some(c) if c < 32 => lin_rec(f, f.arg(v, 0), k.wrapping_mul(1i64 << c), l, depth + 1),
            _ => add_term(l, v, k),
        },
        _ => add_term(l, v, k),
    }
}

struct Simp<'a> {
    f: &'a mut Func,
    pre: Vec<V>,
    changed: bool,
    addr: u64,
    /// The function reads the length of a RISC-V vector register: its frame may have
    /// a part laid out in that.
    vlenb: bool,
}

impl<'a> Simp<'a> {
    fn mk(&mut self, op: Op, ty: Ty, args: &[V]) -> V {
        let v = self.f.add(op, ty, args, self.addr);
        self.pre.push(v);
        v
    }
    fn k(&mut self, ty: Ty, c: u64) -> V {
        self.mk(Op::Const(c & ty.mask()), ty, &[])
    }
    fn set(&mut self, v: V, op: Op, args: &[V]) {
        self.f.insts[v as usize].op = op;
        self.f.insts[v as usize].args = Args::new(args);
        self.changed = true;
    }
    fn is_int_const(&self, v: V) -> Option<u64> {
        match self.f.op(v) {
            Op::Const(c) if self.f.ty(v).is_int() => Some(c),
            Op::Addr(c) => Some(c),
            _ => None,
        }
    }

    /// Returns a replacement value, or rewrites `v` in place.
    fn rule(&mut self, v: V) -> Option<V> {
        let op = self.f.op(v);
        let ty = self.f.ty(v);
        let n = self.f.args(v).len();
        let a = if n > 0 { self.f.arg(v, 0) } else { NOV };
        let b = if n > 1 { self.f.arg(v, 1) } else { NOV };
        match op {
            Op::Phi => {
                let mut same = NOV;
                let mut ok = true;
                for &x in self.f.args(v) {
                    if x == v || x == NOV {
                        continue;
                    }
                    if same == NOV {
                        same = x;
                    } else if x != same && !self.same_leaf(x, same) {
                        ok = false;
                        break;
                    }
                }
                if ok && same != NOV {
                    return Some(same);
                }
                None
            }
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
            | Op::AShr => {
                if !ty.is_int() {
                    return None;
                }
                // A place in a frame with vectors in it: one leaf, however many
                // steps the code takes to get there.
                if self.vlenb && ty == Ty::I64 && matches!(op, Op::Add | Op::Sub) {
                    if let Some((o, k)) = frame_address(self.f, v) {
                        if let (Ok(o32), Ok(k32)) = (i32::try_from(o), i32::try_from(k)) {
                            return Some(if k == 0 {
                                self.mk(Op::StackAddr(o), ty, &[])
                            } else {
                                self.mk(Op::VStackAddr(o32, k32), ty, &[])
                            });
                        }
                    }
                }
                self.arith(v, op, ty, a, b)
            }
            Op::UDiv | Op::SDiv | Op::URem | Op::SRem => {
                if let (Some(x), Some(y)) = (self.is_int_const(a), self.is_int_const(b)) {
                    if let Some(r) = fold_bin(op, ty, x, y) {
                        return Some(self.k(ty, r));
                    }
                }
                if matches!(op, Op::UDiv | Op::SDiv) && self.is_int_const(b) == Some(1) {
                    return Some(a);
                }
                None
            }
            Op::Neg => {
                if let Some(x) = self.is_int_const(a) {
                    return Some(self.k(ty, (x as i64).wrapping_neg() as u64));
                }
                match self.f.op(a) {
                    Op::Neg => Some(self.f.arg(a, 0)),
                    Op::Sub => {
                        let (x, y) = (self.f.arg(a, 0), self.f.arg(a, 1));
                        Some(self.mk(Op::Sub, ty, &[y, x]))
                    }
                    _ => None,
                }
            }
            Op::Not => {
                if let Some(x) = self.is_int_const(a) {
                    return Some(self.k(ty, !x));
                }
                let (x, y) = if self.f.args(a).len() == 2 {
                    (self.f.arg(a, 0), self.f.arg(a, 1))
                } else {
                    (NOV, NOV)
                };
                match self.f.op(a) {
                    Op::Not => Some(self.f.arg(a, 0)),
                    Op::Eq => Some(self.mk(Op::Ne, Ty::I1, &[x, y])),
                    Op::Ne => Some(self.mk(Op::Eq, Ty::I1, &[x, y])),
                    Op::Slt => Some(self.mk(Op::Sle, Ty::I1, &[y, x])),
                    Op::Sle => Some(self.mk(Op::Slt, Ty::I1, &[y, x])),
                    Op::Ult => Some(self.mk(Op::Ule, Ty::I1, &[y, x])),
                    Op::Ule => Some(self.mk(Op::Ult, Ty::I1, &[y, x])),
                    _ => None,
                }
            }
            Op::Eq | Op::Ne | Op::Slt | Op::Sle | Op::Ult | Op::Ule => self.compare(v, op, a, b),
            Op::Zext | Op::Sext => {
                let from = self.f.ty(a);
                if from == ty {
                    return Some(a);
                }
                if let Some(x) = self.is_int_const(a) {
                    let r = if op == Op::Zext {
                        x & from.mask()
                    } else {
                        sext(x, from.bits()) as u64
                    };
                    return Some(self.k(ty, r));
                }
                match self.f.op(a) {
                    Op::Zext => {
                        let x = self.f.arg(a, 0);
                        self.set(v, Op::Zext, &[x]);
                        None
                    }
                    Op::Sext if op == Op::Sext => {
                        let x = self.f.arg(a, 0);
                        self.set(v, Op::Sext, &[x]);
                        None
                    }
                    // Comparison results and other booleans are never negative.
                    _ if op == Op::Sext && from == Ty::I1 => None,
                    _ => None,
                }
            }
            Op::Trunc => {
                let from = self.f.ty(a);
                if from == ty {
                    return Some(a);
                }
                if let Some(x) = self.is_int_const(a) {
                    return Some(self.k(ty, x));
                }
                match self.f.op(a) {
                    Op::Trunc => {
                        let x = self.f.arg(a, 0);
                        self.set(v, Op::Trunc, &[x]);
                        None
                    }
                    Op::Zext | Op::Sext => {
                        let x = self.f.arg(a, 0);
                        let it = self.f.ty(x);
                        if it == ty {
                            Some(x)
                        } else if it.bits() > ty.bits() {
                            self.set(v, Op::Trunc, &[x]);
                            None
                        } else {
                            let o = self.f.op(a);
                            self.set(v, o, &[x]);
                            None
                        }
                    }
                    Op::InsLow => {
                        let low = self.f.arg(a, 1);
                        let lt = self.f.ty(low);
                        if lt == ty {
                            Some(low)
                        } else if lt.bits() > ty.bits() {
                            self.set(v, Op::Trunc, &[low]);
                            None
                        } else {
                            None
                        }
                    }
                    Op::And => {
                        let y = self.f.arg(a, 1);
                        match self.is_int_const(y) {
                            Some(c) if c & ty.mask() == ty.mask() => {
                                let x = self.f.arg(a, 0);
                                self.set(v, Op::Trunc, &[x]);
                                None
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            Op::InsLow => {
                let lt = self.f.ty(b);
                if let (Some(x), Some(y)) = (self.is_int_const(a), self.is_int_const(b)) {
                    return Some(self.k(ty, (x & !lt.mask()) | (y & lt.mask())));
                }
                match self.f.op(a) {
                    Op::Clobber(_) | Op::Undef => {
                        self.set(v, Op::Zext, &[b]);
                        None
                    }
                    Op::Init(l) if l < LOC_FREG && self.scratch_at_entry(l) => {
                        self.set(v, Op::Zext, &[b]);
                        None
                    }
                    Op::Const(c) if c & !lt.mask() == 0 => {
                        self.set(v, Op::Zext, &[b]);
                        None
                    }
                    Op::Zext if self.f.ty(self.f.arg(a, 0)).bits() <= lt.bits() => {
                        self.set(v, Op::Zext, &[b]);
                        None
                    }
                    Op::InsLow if self.f.ty(self.f.arg(a, 1)).bits() <= lt.bits() => {
                        let base = self.f.arg(a, 0);
                        self.set(v, Op::InsLow, &[base, b]);
                        None
                    }
                    _ => None,
                }
            }
            Op::Select => {
                let c = self.f.arg(v, 2);
                if let Some(x) = self.is_int_const(a) {
                    return Some(if x & 1 != 0 { b } else { c });
                }
                if b == c {
                    return Some(b);
                }
                if ty.is_int() {
                    if let (Some(x), Some(y)) = (self.is_int_const(b), self.is_int_const(c)) {
                        if x == 1 && y == 0 {
                            if ty == Ty::I1 {
                                return Some(a);
                            }
                            self.set(v, Op::Zext, &[a]);
                            return None;
                        }
                        if x == 0 && y == 1 {
                            let na = self.mk(Op::Not, Ty::I1, &[a]);
                            if ty == Ty::I1 {
                                return Some(na);
                            }
                            self.set(v, Op::Zext, &[na]);
                            return None;
                        }
                    }
                }
                if self.f.op(a) == Op::Not && self.f.ty(a) == Ty::I1 {
                    let x = self.f.arg(a, 0);
                    self.set(v, Op::Select, &[x, c, b]);
                }
                None
            }
            Op::Cond(cc) => self.cond(cc, a),
            // The low part of a vector that is no wider than that.
            Op::VecTo if ty.is_vec() && self.f.ty(a) == ty => Some(a),
            Op::VecTo
                if ty.is_vec()
                    && self.f.op(a) == Op::VecTo
                    && self.f.ty(a).is_vec()
                    && self.f.ty(a).bits() >= ty.bits() =>
            {
                let x = self.f.arg(a, 0);
                self.set(v, Op::VecTo, &[x]);
                None
            }
            Op::VecTo => match self.f.op(a) {
                Op::VecFrom => {
                    let x = self.f.arg(a, 0);
                    let xt = self.f.ty(x);
                    if xt == ty {
                        Some(x)
                    } else if xt.bits() == ty.bits() {
                        self.set(v, Op::Bitcast, &[x]);
                        None
                    } else {
                        None
                    }
                }
                Op::Const(0) => Some(self.k_any(ty, 0)),
                _ => None,
            },
            Op::Bitcast => {
                let from = self.f.ty(a);
                if from == ty {
                    return Some(a);
                }
                match self.f.op(a) {
                    Op::Bitcast if self.f.ty(self.f.arg(a, 0)) == ty => Some(self.f.arg(a, 0)),
                    Op::Const(c) => Some(self.k_any(ty, c)),
                    _ => None,
                }
            }
            Op::Intrin(name) => {
                if n != 3 {
                    return None;
                }
                let nm = self.f.strs[name as usize].clone();
                let (hi, lo, d) = (a, b, self.f.arg(v, 2));
                let bits = ty.bits();
                match nm.as_str() {
                    "__sdiv" | "__srem" => {
                        let ok = match self.f.op(hi) {
                            Op::AShr => {
                                self.f.arg(hi, 0) == lo
                                    && self.is_int_const(self.f.arg(hi, 1)) == Some(bits as u64 - 1)
                            }
                            Op::Const(h) => match self.is_int_const(lo) {
                                Some(l0) => (sext(l0, bits) >> 63) as u64 & ty.mask() == h,
                                None => false,
                            },
                            _ => false,
                        };
                        if ok {
                            self.set(
                                v,
                                if nm == "__sdiv" { Op::SDiv } else { Op::SRem },
                                &[lo, d],
                            );
                        }
                        None
                    }
                    "__udiv" | "__urem" => {
                        if self.is_int_const(hi) == Some(0) {
                            self.set(
                                v,
                                if nm == "__udiv" { Op::UDiv } else { Op::URem },
                                &[lo, d],
                            );
                        }
                        None
                    }
                    _ => None,
                }
            }
            // Sixteen bits stored are the same bits whatever they are taken for: a
            // half float, the other sixteen-bit format or an integer.
            Op::Store if n == 2 && self.f.op(b) == Op::Bitcast && sixteen(self.f.ty(b)) => {
                let x = self.f.arg(b, 0);
                if sixteen(self.f.ty(x)) {
                    self.set(v, Op::Store, &[a, x]);
                }
                None
            }
            _ => None,
        }
    }

    fn k_any(&mut self, ty: Ty, c: u64) -> V {
        let c = if ty.bits() < 64 && ty.bits() > 0 {
            c & ty.mask()
        } else {
            c
        };
        self.mk(Op::Const(c), ty, &[])
    }

    /// `~zext(flag)`
    fn is_not_bool(&self, v: V) -> bool {
        self.f.op(v) == Op::Not && {
            let x = self.f.arg(v, 0);
            self.f.op(x) == Op::Zext && self.f.ty(self.f.arg(x, 0)) == Ty::I1
        }
    }

    fn scratch_at_entry(&self, loc: u32) -> bool {
        // x86 registers that hold neither an argument nor a callee-saved value on entry.
        matches!(loc, 0 | 10 | 11)
    }

    fn same_leaf(&self, x: V, y: V) -> bool {
        if self.f.ty(x) != self.f.ty(y) {
            return false;
        }
        match (self.f.op(x), self.f.op(y)) {
            (Op::Const(a), Op::Const(b)) => a == b,
            (Op::Addr(a), Op::Addr(b)) => a == b,
            (Op::StackAddr(a), Op::StackAddr(b)) => a == b,
            (Op::VStackAddr(a, k), Op::VStackAddr(b, n)) => a == b && k == n,
            _ => false,
        }
    }

    /// `v` as a choice between two values by whether `x` is set (true, or not zero):
    /// (x, value when it is, value when it is not).
    fn test_select(&self, v: V) -> Option<(V, V, V)> {
        if self.f.op(v) != Op::Select {
            return None;
        }
        let (mut c, mut t, mut f) = (self.f.arg(v, 0), self.f.arg(v, 1), self.f.arg(v, 2));
        for _ in 0..4 {
            match self.f.op(c) {
                Op::Not if self.f.ty(c) == Ty::I1 => {
                    c = self.f.arg(c, 0);
                    std::mem::swap(&mut t, &mut f);
                }
                Op::Ne | Op::Eq if self.is_int_const(self.f.arg(c, 1)) == Some(0) => {
                    if self.f.op(c) == Op::Eq {
                        std::mem::swap(&mut t, &mut f);
                    }
                    c = self.f.arg(c, 0);
                }
                _ => break,
            }
        }
        Some((c, t, f))
    }

    fn arith(&mut self, v: V, op: Op, ty: Ty, a: V, b: V) -> Option<V> {
        let bits = ty.bits();
        let ca = self.is_int_const(a);
        let cb = self.is_int_const(b);
        if let (Some(x), Some(y)) = (ca, cb) {
            if let Some(r) = fold_bin(op, ty, x, y) {
                let addr = matches!(op, Op::Add | Op::Sub)
                    && ty == Ty::I64
                    && (matches!(self.f.op(a), Op::Addr(_)) != matches!(self.f.op(b), Op::Addr(_)));
                return Some(if addr {
                    self.mk(Op::Addr(r), ty, &[])
                } else {
                    self.k(ty, r)
                });
            }
        }
        // Two selects on one test, each zero on the side the other is not: the halves
        // of a select without a branch (czero.eqz and czero.nez joined by or).
        if matches!(op, Op::Or | Op::Add | Op::Xor) {
            if let (Some((x, t1, f1)), Some((y, t2, f2))) = (self.test_select(a), self.test_select(b)) {
                let zero = |s: &Self, v: V| s.is_int_const(v) == Some(0);
                let halves = if x != y {
                    None
                } else if zero(self, f1) && zero(self, t2) {
                    Some((t1, f2))
                } else if zero(self, t1) && zero(self, f2) {
                    Some((t2, f1))
                } else {
                    None
                };
                if let Some((t, f)) = halves {
                    let c = if self.f.ty(x) == Ty::I1 {
                        x
                    } else {
                        let z = self.k(self.f.ty(x), 0);
                        self.mk(Op::Ne, Ty::I1, &[x, z])
                    };
                    self.set(v, Op::Select, &[c, t, f]);
                    return None;
                }
            }
        }
        // Constants to the right for commutative operations.
        if ca.is_some() && cb.is_none() && op.is_commutative() {
            self.set(v, op, &[b, a]);
            return None;
        }
        // Stack addresses.
        if let Op::StackAddr(o) = self.f.op(a) {
            if let Some(c) = cb {
                match op {
                    Op::Add => {
                        return Some(self.mk(Op::StackAddr(o.wrapping_add(c as i64)), ty, &[]))
                    }
                    Op::Sub => {
                        return Some(self.mk(Op::StackAddr(o.wrapping_sub(c as i64)), ty, &[]))
                    }
                    // Stack realignment: keep the symbolic offset (a consistent renaming
                    // of everything addressed through the aligned pointer).
                    Op::And if (c as i64) < 0 && (c as i64) >= -4096 => return Some(a),
                    _ => {}
                }
            }
        }
        // The same realignment of a stack pointer in a frame with vectors in it.
        if let (Op::VStackAddr(..), Op::And, Some(c)) = (self.f.op(a), op, cb) {
            if (c as i64) < 0 && (c as i64) >= -4096 {
                return Some(a);
            }
        }
        match op {
            Op::Add => {
                if cb == Some(0) {
                    return Some(a);
                }
                if let Some(c) = cb {
                    // (stack address + index) + c: keep the constant with the base.
                    if self.f.op(a) == Op::Add && !matches!(self.f.op(b), Op::Addr(_)) {
                        let (p, q) = (self.f.arg(a, 0), self.f.arg(a, 1));
                        for (base, other) in [(p, q), (q, p)] {
                            if let Op::StackAddr(o) = self.f.op(base) {
                                let nb = self.mk(Op::StackAddr(o.wrapping_add(c as i64)), ty, &[]);
                                self.set(v, Op::Add, &[nb, other]);
                                return None;
                            }
                        }
                    }
                    if self.f.op(a) == Op::Add {
                        if let Some(c1) = self.is_int_const(self.f.arg(a, 1)) {
                            let x = self.f.arg(a, 0);
                            let isaddr = matches!(self.f.op(self.f.arg(a, 1)), Op::Addr(_))
                                || matches!(self.f.op(b), Op::Addr(_));
                            let s = c1.wrapping_add(c) & ty.mask();
                            let k = if isaddr && ty == Ty::I64 {
                                self.mk(Op::Addr(s), ty, &[])
                            } else {
                                self.k(ty, s)
                            };
                            self.set(v, Op::Add, &[x, k]);
                            return None;
                        }
                    }
                }
                // x + (-y) -> x - y
                if self.f.op(b) == Op::Neg {
                    let y = self.f.arg(b, 0);
                    self.set(v, Op::Sub, &[a, y]);
                    return None;
                }
                None
            }
            Op::Sub => {
                if a == b {
                    return Some(self.k(ty, 0));
                }
                if let Some(c) = cb {
                    if matches!(self.f.op(b), Op::Addr(_)) {
                        return None;
                    }
                    if c == 0 {
                        return Some(a);
                    }
                    let k = self.k(ty, (c as i64).wrapping_neg() as u64);
                    self.set(v, Op::Add, &[a, k]);
                    return None;
                }
                if ca == Some(0) {
                    self.set(v, Op::Neg, &[b]);
                    return None;
                }
                // (x + y) - y, (x + y) - x
                if self.f.op(a) == Op::Add {
                    let (x, y) = (self.f.arg(a, 0), self.f.arg(a, 1));
                    if y == b {
                        return Some(x);
                    }
                    if x == b {
                        return Some(y);
                    }
                }
                None
            }
            Op::Mul => match cb {
                Some(0) => Some(self.k(ty, 0)),
                Some(1) => Some(a),
                Some(c) => {
                    if self.f.op(a) == Op::Mul {
                        if let Some(c1) = self.is_int_const(self.f.arg(a, 1)) {
                            let x = self.f.arg(a, 0);
                            let k = self.k(ty, c1.wrapping_mul(c));
                            self.set(v, Op::Mul, &[x, k]);
                        }
                    }
                    None
                }
                None => None,
            },
            Op::And | Op::Or | Op::Xor
                if ty != Ty::I1
                    && self.f.op(a) == Op::Zext
                    && self.f.op(b) == Op::Zext
                    && self.f.ty(self.f.arg(a, 0)) == Ty::I1
                    && self.f.ty(self.f.arg(b, 0)) == Ty::I1 =>
            {
                // Bitwise logic on two flags is logic on booleans.
                let (x, y) = (self.f.arg(a, 0), self.f.arg(b, 0));
                let t = self.mk(op, Ty::I1, &[x, y]);
                self.set(v, Op::Zext, &[t]);
                None
            }
            Op::And
                if ty != Ty::I1
                    && ((self.f.op(a) == Op::Zext
                        && self.f.ty(self.f.arg(a, 0)) == Ty::I1
                        && self.is_not_bool(b))
                        || (self.f.op(b) == Op::Zext
                            && self.f.ty(self.f.arg(b, 0)) == Ty::I1
                            && self.is_not_bool(a))) =>
            {
                // flag & ~flag (only bit 0 survives): logic on booleans.
                let (z, nz) = if self.is_not_bool(b) { (a, b) } else { (b, a) };
                let x = self.f.arg(z, 0);
                let y = self.f.arg(self.f.arg(nz, 0), 0);
                let ny = self.mk(Op::Not, Ty::I1, &[y]);
                let t = self.mk(Op::And, Ty::I1, &[x, ny]);
                self.set(v, Op::Zext, &[t]);
                None
            }
            Op::And => {
                if a == b {
                    return Some(a);
                }
                match cb {
                    Some(0) => Some(self.k(ty, 0)),
                    Some(c) if c & ty.mask() == ty.mask() => Some(a),
                    Some(c) => {
                        if ty == Ty::I1 {
                            return None;
                        }
                        let narrow = match c {
                            0xff if bits > 8 => Some(Ty::I8),
                            0xffff if bits > 16 => Some(Ty::I16),
                            0xffff_ffff if bits > 32 => Some(Ty::I32),
                            _ => None,
                        };
                        if let Some(nt) = narrow {
                            let t = self.mk(Op::Trunc, nt, &[a]);
                            self.set(v, Op::Zext, &[t]);
                            return None;
                        }
                        if self.f.op(a) == Op::And {
                            if let Some(c1) = self.is_int_const(self.f.arg(a, 1)) {
                                let x = self.f.arg(a, 0);
                                let k = self.k(ty, c1 & c);
                                self.set(v, Op::And, &[x, k]);
                                return None;
                            }
                        }
                        // (zext x) & c where c covers x entirely
                        if self.f.op(a) == Op::Zext {
                            let it = self.f.ty(self.f.arg(a, 0));
                            if c & it.mask() == it.mask() {
                                return Some(a);
                            }
                        }
                        None
                    }
                    None => None,
                }
            }
            Op::Or => {
                if a == b {
                    return Some(a);
                }
                match cb {
                    Some(0) => Some(a),
                    Some(c) if c & ty.mask() == ty.mask() => Some(self.k(ty, ty.mask())),
                    _ => None,
                }
            }
            Op::Xor => {
                if a == b {
                    return Some(self.k(ty, 0));
                }
                match cb {
                    Some(0) => Some(a),
                    Some(c) if c & ty.mask() == ty.mask() => {
                        self.set(v, Op::Not, &[a]);
                        None
                    }
                    _ => None,
                }
            }
            Op::Shl | Op::LShr | Op::AShr => {
                let c = cb?;
                if c == 0 {
                    return Some(a);
                }
                if c >= bits as u64 {
                    return None;
                }
                // Logical shift down to the sign bit: x < 0.
                if op == Op::LShr && c == bits as u64 - 1 && bits >= 8 {
                    let z = self.k(ty, 0);
                    let t = self.mk(Op::Slt, Ty::I1, &[a, z]);
                    self.set(v, Op::Zext, &[t]);
                    return None;
                }
                // (x << c) >> c : zero / sign extension of the low part
                if op != Op::Shl
                    && self.f.op(a) == Op::Shl
                    && self.is_int_const(self.f.arg(a, 1)) == Some(c)
                {
                    let low = bits as u64 - c;
                    let nt = match low {
                        8 => Some(Ty::I8),
                        16 => Some(Ty::I16),
                        32 => Some(Ty::I32),
                        _ => None,
                    };
                    if let Some(nt) = nt {
                        let x = self.f.arg(a, 0);
                        let t = self.mk(Op::Trunc, nt, &[x]);
                        self.set(v, if op == Op::LShr { Op::Zext } else { Op::Sext }, &[t]);
                        return None;
                    }
                }
                // ((hi << c) | lo) >> c, with lo narrower than c bits and hi narrow
                // enough not to be cut by the shift: hi. (ah read back after al and ah
                // were written.)
                if op == Op::LShr && self.f.op(a) == Op::Or {
                    let narrow = |s: &Self, x: V, max: u64| {
                        s.f.op(x) == Op::Zext && (s.f.ty(s.f.arg(x, 0)).bits() as u64) <= max
                    };
                    let (x, y) = (self.f.arg(a, 0), self.f.arg(a, 1));
                    for (lo, sh) in [(x, y), (y, x)] {
                        if self.f.op(sh) == Op::Shl
                            && self.is_int_const(self.f.arg(sh, 1)) == Some(c)
                            && narrow(self, lo, c)
                        {
                            let hi = self.f.arg(sh, 0);
                            if narrow(self, hi, bits as u64 - c) {
                                return Some(hi);
                            }
                        }
                    }
                }
                if op == Op::Shl && self.f.op(a) == Op::Shl {
                    if let Some(c1) = self.is_int_const(self.f.arg(a, 1)) {
                        if c1 + c < bits as u64 {
                            let x = self.f.arg(a, 0);
                            let k = self.k(ty, c1 + c);
                            self.set(v, Op::Shl, &[x, k]);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn compare(&mut self, v: V, op: Op, a: V, b: V) -> Option<V> {
        let ty = self.f.ty(a);
        if !ty.is_int() {
            return None;
        }
        let ca = self.is_int_const(a);
        let cb = self.is_int_const(b);
        if let (Some(x), Some(y)) = (ca, cb) {
            if let Some(r) = fold_bin(op, ty, x, y) {
                return Some(self.k(Ty::I1, r));
            }
        }
        if a == b {
            let r = matches!(op, Op::Eq | Op::Sle | Op::Ule) as u64;
            return Some(self.k(Ty::I1, r));
        }
        let eqne = matches!(op, Op::Eq | Op::Ne);
        if eqne && ca.is_some() && cb.is_none() {
            self.set(v, op, &[b, a]);
            return None;
        }
        let (oa, ob) = (self.f.op(a), self.f.op(b));
        // Both sides extended the same way from the same width.
        if (oa == Op::Sext && ob == Op::Sext) || (oa == Op::Zext && ob == Op::Zext) {
            let (x, y) = (self.f.arg(a, 0), self.f.arg(b, 0));
            if self.f.ty(x) == self.f.ty(y) && self.f.ty(x) != Ty::I1 {
                let nop = if oa == Op::Zext {
                    match op {
                        Op::Slt => Op::Ult,
                        Op::Sle => Op::Ule,
                        o => o,
                    }
                } else {
                    op
                };
                self.set(v, nop, &[x, y]);
                return None;
            }
        }
        // One side extended, the other a constant that fits.
        for (ext, k, ext_left) in [(a, cb, true), (b, ca, false)] {
            let Some(c) = k else { continue };
            let eo = self.f.op(ext);
            if eo != Op::Sext && eo != Op::Zext {
                continue;
            }
            let x = self.f.arg(ext, 0);
            let it = self.f.ty(x);
            if it == Ty::I1 {
                continue;
            }
            let fits = if eo == Op::Sext {
                sext(c & it.mask(), it.bits()) as u64 & ty.mask() == c & ty.mask()
            } else {
                c & ty.mask() <= it.mask()
            };
            if !fits {
                continue;
            }
            let nop = if eo == Op::Zext {
                match op {
                    Op::Slt => Op::Ult,
                    Op::Sle => Op::Ule,
                    o => o,
                }
            } else {
                op
            };
            let kc = self.k(it, c);
            if ext_left {
                self.set(v, nop, &[x, kc]);
            } else {
                self.set(v, nop, &[kc, x]);
            }
            return None;
        }
        if eqne {
            if let Some(c) = cb {
                // Booleans against 0 / 1.
                if ty == Ty::I1 {
                    let truth = (c & 1 == 1) == (op == Op::Eq);
                    return Some(if truth {
                        a
                    } else {
                        self.mk(Op::Not, Ty::I1, &[a])
                    });
                }
                match oa {
                    Op::Neg if c == 0 => {
                        let x = self.f.arg(a, 0);
                        self.set(v, op, &[x, b]);
                        return None;
                    }
                    Op::Zext if c == 0 && self.f.ty(self.f.arg(a, 0)) == Ty::I1 => {
                        let x = self.f.arg(a, 0);
                        return Some(if op == Op::Ne {
                            x
                        } else {
                            self.mk(Op::Not, Ty::I1, &[x])
                        });
                    }
                    _ => {}
                }
            }
            return None;
        }
        // x <u 1  ==  x == 0 ;  0 <u x  ==  x != 0 ;  x <=u 0 ; 1 <=u x
        match (op, ca, cb) {
            (Op::Ult, _, Some(1)) | (Op::Ule, _, Some(0)) => {
                let z = self.k(ty, 0);
                self.set(v, Op::Eq, &[a, z]);
            }
            (Op::Ult, Some(0), _) | (Op::Ule, Some(1), _) => {
                let z = self.k(ty, 0);
                self.set(v, Op::Ne, &[b, z]);
            }
            _ => {}
        }
        None
    }

    fn cond(&mut self, cc: Cc, fl: V) -> Option<V> {
        let Op::Flags(kind) = self.f.op(fl) else {
            return None;
        };
        let a = self.f.arg(fl, 0);
        let b = if self.f.args(fl).len() > 1 {
            self.f.arg(fl, 1)
        } else {
            NOV
        };
        let ty = self.f.ty(a);
        let i1 = Ty::I1;
        match kind {
            FlagKind::Sub | FlagKind::Dec => {
                let carry = matches!(cc, Cc::B | Cc::Ae | Cc::Be | Cc::A);
                if kind == FlagKind::Dec && carry {
                    return None;
                }
                Some(match cc {
                    // Through the difference: when the instruction also stored it
                    // (sub/dec in a loop) the test reads `--n != 0`; `late_compares`
                    // turns it back into `a == b` when nothing else uses the result.
                    Cc::E | Cc::Ne => {
                        let d = self.mk(Op::Sub, ty, &[a, b]);
                        let z = self.k(ty, 0);
                        self.mk(if cc == Cc::E { Op::Eq } else { Op::Ne }, i1, &[d, z])
                    }
                    Cc::L => self.mk(Op::Slt, i1, &[a, b]),
                    Cc::Ge => self.mk(Op::Sle, i1, &[b, a]),
                    Cc::Le => self.mk(Op::Sle, i1, &[a, b]),
                    Cc::G => self.mk(Op::Slt, i1, &[b, a]),
                    Cc::B => self.mk(Op::Ult, i1, &[a, b]),
                    Cc::Ae => self.mk(Op::Ule, i1, &[b, a]),
                    Cc::Be => self.mk(Op::Ule, i1, &[a, b]),
                    Cc::A => self.mk(Op::Ult, i1, &[b, a]),
                    Cc::S | Cc::Ns => {
                        let d = self.mk(Op::Sub, ty, &[a, b]);
                        let z = self.k(ty, 0);
                        if cc == Cc::S {
                            self.mk(Op::Slt, i1, &[d, z])
                        } else {
                            self.mk(Op::Sle, i1, &[z, d])
                        }
                    }
                    _ => return None,
                })
            }
            FlagKind::Add | FlagKind::Inc => {
                let r = self.mk(Op::Add, ty, &[a, b]);
                let z = self.k(ty, 0);
                Some(match cc {
                    Cc::E => self.mk(Op::Eq, i1, &[r, z]),
                    Cc::Ne => self.mk(Op::Ne, i1, &[r, z]),
                    Cc::S => self.mk(Op::Slt, i1, &[r, z]),
                    Cc::Ns => self.mk(Op::Sle, i1, &[z, r]),
                    Cc::B if kind == FlagKind::Add => self.mk(Op::Ult, i1, &[r, a]),
                    Cc::Ae if kind == FlagKind::Add => self.mk(Op::Ule, i1, &[a, r]),
                    // inc: the true (unwrapped) result a + 1 compared with zero.
                    Cc::L if kind == FlagKind::Inc => {
                        let m1 = self.k(ty, u64::MAX);
                        self.mk(Op::Slt, i1, &[a, m1])
                    }
                    Cc::Ge if kind == FlagKind::Inc => {
                        let m1 = self.k(ty, u64::MAX);
                        self.mk(Op::Sle, i1, &[m1, a])
                    }
                    Cc::Le if kind == FlagKind::Inc => {
                        let m1 = self.k(ty, u64::MAX);
                        self.mk(Op::Sle, i1, &[a, m1])
                    }
                    Cc::G if kind == FlagKind::Inc => {
                        let m1 = self.k(ty, u64::MAX);
                        self.mk(Op::Slt, i1, &[m1, a])
                    }
                    _ => return None,
                })
            }
            FlagKind::Logic | FlagKind::Result => {
                let z = self.k(ty, 0);
                let full = kind == FlagKind::Logic;
                Some(match cc {
                    Cc::E => self.mk(Op::Eq, i1, &[a, z]),
                    Cc::Ne => self.mk(Op::Ne, i1, &[a, z]),
                    Cc::S => self.mk(Op::Slt, i1, &[a, z]),
                    Cc::Ns => self.mk(Op::Sle, i1, &[z, a]),
                    Cc::L if full => self.mk(Op::Slt, i1, &[a, z]),
                    Cc::Ge if full => self.mk(Op::Sle, i1, &[z, a]),
                    Cc::Le if full => self.mk(Op::Sle, i1, &[a, z]),
                    Cc::G if full => self.mk(Op::Slt, i1, &[z, a]),
                    Cc::B | Cc::O if full => self.k(i1, 0),
                    Cc::Ae | Cc::No if full => self.k(i1, 1),
                    Cc::Be if full => self.mk(Op::Eq, i1, &[a, z]),
                    Cc::A if full => self.mk(Op::Ne, i1, &[a, z]),
                    _ => return None,
                })
            }
            FlagKind::FCmp => Some(match cc {
                Cc::A => self.mk(Op::FLt, i1, &[b, a]),
                Cc::Ae => self.mk(Op::FLe, i1, &[b, a]),
                Cc::B => {
                    let t = self.mk(Op::FLe, i1, &[b, a]);
                    self.mk(Op::Not, i1, &[t])
                }
                Cc::Be => {
                    let t = self.mk(Op::FLt, i1, &[b, a]);
                    self.mk(Op::Not, i1, &[t])
                }
                Cc::E => {
                    let t = self.mk(Op::FOne, i1, &[a, b]);
                    self.mk(Op::Not, i1, &[t])
                }
                Cc::Ne => self.mk(Op::FOne, i1, &[a, b]),
                Cc::P => self.mk(Op::FUno, i1, &[a, b]),
                Cc::Np => {
                    let t = self.mk(Op::FUno, i1, &[a, b]);
                    self.mk(Op::Not, i1, &[t])
                }
                _ => return None,
            }),
            FlagKind::Bt => {
                if !matches!(cc, Cc::B | Cc::Ae) {
                    return None;
                }
                let s = self.mk(Op::LShr, ty, &[a, b]);
                let one = self.k(ty, 1);
                let m = self.mk(Op::And, ty, &[s, one]);
                let z = self.k(ty, 0);
                Some(self.mk(if cc == Cc::B { Op::Ne } else { Op::Eq }, i1, &[m, z]))
            }
            FlagKind::ZfCf | FlagKind::ZfCfOnly => {
                // `a` is ZF and `b` is CF, as conditions.
                let full = kind == FlagKind::ZfCf;
                Some(match cc {
                    Cc::E => a,
                    Cc::Ne => self.mk(Op::Not, i1, &[a]),
                    Cc::B => b,
                    Cc::Ae => self.mk(Op::Not, i1, &[b]),
                    Cc::Be => self.mk(Op::Or, i1, &[b, a]),
                    Cc::A => {
                        let o = self.mk(Op::Or, i1, &[b, a]);
                        self.mk(Op::Not, i1, &[o])
                    }
                    // SF = OF = 0
                    Cc::S | Cc::O | Cc::L if full => self.k(i1, 0),
                    Cc::Ns | Cc::No | Cc::Ge if full => self.k(i1, 1),
                    Cc::Le if full => a,
                    Cc::G if full => self.mk(Op::Not, i1, &[a]),
                    _ => return None,
                })
            }
            FlagKind::Other => None,
        }
    }
}

fn sixteen(t: Ty) -> bool {
    matches!(t, Ty::I16 | Ty::F16 | Ty::BF16)
}

/// Sixteen bits loaded as one type and only ever looked at as another (a half float
/// as its bits, or as the other sixteen-bit float format) are loaded as that.
pub(crate) fn retype_loads(f: &mut Func) -> bool {
    let n = f.insts.len();
    let mut users: Vec<Vec<V>> = vec![Vec::new(); n];
    let mut term_used = vec![false; n];
    for (bi, b) in f.blocks.iter().enumerate() {
        for &v in &b.insts {
            for &a in f.insts[v as usize].args.as_slice() {
                if a != NOV {
                    users[a as usize].push(v);
                }
            }
        }
        for u in f.term_uses(bi as B) {
            term_used[u as usize] = true;
        }
    }
    let mut changed = false;
    for v in 0..n as V {
        if f.fwd[v as usize] != v || f.op(v) != Op::Load || !sixteen(f.ty(v)) || term_used[v as usize] {
            continue;
        }
        let us = &users[v as usize];
        let Some(&first) = us.first() else { continue };
        let to = f.ty(first);
        if to == f.ty(v) || !sixteen(to) || !us.iter().all(|&u| f.op(u) == Op::Bitcast && f.ty(u) == to) {
            continue;
        }
        f.insts[v as usize].ty = to;
        for u in us.clone() {
            f.replace(u, v);
        }
        changed = true;
    }
    if changed {
        f.compact();
    }
    changed
}

/// Vector registers are typed by what is in them. A phi and the entry value of a
/// register start out 128 bits wide: give the entry values the width of the widest
/// register the function names, and each phi the width of its widest input.
pub(crate) fn widen_vectors(f: &mut Func) {
    if f.vec_bits <= 128 {
        return;
    }
    let wide = Ty::vec(f.vec_bits);
    let mut phis: Vec<V> = Vec::new();
    for b in &f.blocks {
        for &v in &b.insts {
            let i = &mut f.insts[v as usize];
            match i.op {
                Op::Init(l) if is_freg(l) && i.ty == Ty::Vec => i.ty = wide,
                Op::Phi if i.ty == Ty::Vec => phis.push(v),
                _ => {}
            }
        }
    }
    for _ in 0..8 {
        let mut changed = false;
        for &p in &phis {
            let mut bits = f.ty(p).bits();
            for &a in f.args(p) {
                if a != NOV && a != p {
                    let t = f.ty(f.res_ro(a));
                    if t.is_vec() {
                        bits = bits.max(t.bits());
                    }
                }
            }
            if bits > f.ty(p).bits() {
                f.insts[p as usize].ty = Ty::vec(bits);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn cse_able(op: Op) -> bool {
    matches!(
        op,
        Op::Const(_)
            | Op::Addr(_)
            | Op::StackAddr(_)
            | Op::VStackAddr(..)
            | Op::Add
            | Op::Sub
            | Op::Mul
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::Rotl
            | Op::Rotr
            | Op::MulHS
            | Op::MulHU
            | Op::MulHSU
            | Op::Neg
            | Op::Not
            | Op::Eq
            | Op::Ne
            | Op::Slt
            | Op::Sle
            | Op::Ult
            | Op::Ule
            | Op::Zext
            | Op::Sext
            | Op::Trunc
            | Op::InsLow
            | Op::Select
            | Op::FEq
            | Op::FLt
            | Op::FLe
            | Op::FOne
            | Op::FUno
            | Op::Bitcast
            | Op::VecFrom
            | Op::VecTo
            | Op::Flags(_)
            | Op::Cond(_)
    )
}

/// Run local rewrites to a fixpoint (bounded). Returns true if anything changed.
pub(crate) fn simplify(f: &mut Func) -> bool {
    let mut any = false;
    let rpo = f.rpo.clone();
    let vlenb = f.strs.iter().any(|s| s == crate::lift_rv::VLENB);
    for _round in 0..24 {
        let mut s = Simp {
            f,
            pre: Vec::new(),
            changed: false,
            addr: 0,
            vlenb,
        };
        let mut cse: HashMap<(Op, Ty, [V; 3]), V> = HashMap::new();
        for &b in &rpo {
            cse.clear();
            let list = std::mem::take(&mut s.f.blocks[b as usize].insts);
            let mut out: Vec<V> = Vec::with_capacity(list.len());
            for v in list {
                if s.f.fwd[v as usize] != v || s.f.insts[v as usize].op == Op::Nop {
                    continue;
                }
                let na = s.f.insts[v as usize].args.len();
                for k in 0..na {
                    let a = s.f.insts[v as usize].args.as_slice()[k];
                    if a != NOV {
                        let r = s.f.res(a);
                        s.f.insts[v as usize].args.as_mut_slice()[k] = r;
                    }
                }
                s.addr = s.f.insts[v as usize].addr;
                let r = s.rule(v);
                out.append(&mut s.pre);
                match r {
                    Some(w) => {
                        let w = s.f.res(w);
                        if w != v {
                            s.f.replace(v, w);
                            s.changed = true;
                            continue;
                        }
                        out.push(v);
                    }
                    None => {
                        let op = s.f.insts[v as usize].op;
                        let na = s.f.insts[v as usize].args.len();
                        if cse_able(op) && na <= 3 {
                            let mut key = [NOV; 3];
                            key[..na].copy_from_slice(s.f.insts[v as usize].args.as_slice());
                            match cse.entry((op, s.f.insts[v as usize].ty, key)) {
                                std::collections::hash_map::Entry::Occupied(e) => {
                                    let w = *e.get();
                                    s.f.replace(v, w);
                                    s.changed = true;
                                    continue;
                                }
                                std::collections::hash_map::Entry::Vacant(e) => {
                                    e.insert(v);
                                }
                            }
                        }
                        out.push(v);
                    }
                }
            }
            s.f.blocks[b as usize].insts = out;
        }
        let changed = s.changed;
        f.compact();
        if !changed {
            break;
        }
        any = true;
    }
    any
}

/// Remove instructions whose value is unused and that have no side effect.
pub(crate) fn dce(f: &mut Func) {
    let n = f.insts.len();
    let mut live = vec![false; n];
    let mut work: Vec<V> = Vec::new();
    for bi in 0..f.blocks.len() {
        for &v in &f.blocks[bi].insts {
            if f.insts[v as usize].op.has_side_effect() && !live[v as usize] {
                live[v as usize] = true;
                work.push(v);
            }
        }
        for u in f.term_uses(bi as B) {
            if !live[u as usize] {
                live[u as usize] = true;
                work.push(u);
            }
        }
    }
    while let Some(v) = work.pop() {
        for &a in f.insts[v as usize].args.as_slice() {
            if a != NOV && !live[a as usize] {
                live[a as usize] = true;
                work.push(a);
            }
        }
    }
    for b in f.blocks.iter_mut() {
        b.insts.retain(|&v| live[v as usize]);
    }
}

/// `Cond(cc, phi(flags...))`: evaluate the condition in each predecessor instead, so
/// flags never have to live in a variable.
pub(crate) fn split_cond_phis(f: &mut Func) -> bool {
    let mut changed = false;
    for bi in 0..f.blocks.len() {
        let list = f.blocks[bi].insts.clone();
        for v in list {
            let Op::Cond(cc) = f.insts[v as usize].op else {
                continue;
            };
            let p = f.arg(v, 0);
            if f.op(p) != Op::Phi || f.ty(p) != Ty::Flags {
                continue;
            }
            // Locate the phi's block.
            let Some(pb) = (0..f.blocks.len()).find(|&x| f.blocks[x].insts.contains(&p)) else {
                continue;
            };
            let preds = f.blocks[pb].preds.clone();
            let pargs: Vec<V> = f.args(p).to_vec();
            if preds.len() != pargs.len() {
                continue;
            }
            let addr = f.insts[v as usize].addr;
            let mut nargs = Vec::with_capacity(preds.len());
            for (k, &pr) in preds.iter().enumerate() {
                let c = f.add(Op::Cond(cc), Ty::I1, &[pargs[k]], addr);
                f.blocks[pr as usize].insts.push(c);
                nargs.push(c);
            }
            let np = f.add_vec(Op::Phi, Ty::I1, nargs, addr);
            f.blocks[pb].insts.insert(0, np);
            f.replace(v, np);
            changed = true;
        }
    }
    if changed {
        f.compact();
    }
    changed
}

/// Width narrowing (see module docs in `pipeline.rs`): hoist extensions out of phis and
/// narrow arithmetic whose every use truncates it.
pub(crate) fn narrow(f: &mut Func, arg_locs: &[u32]) -> bool {
    let n = f.insts.len();
    // Use lists (users per value) and terminator uses.
    let mut users: Vec<Vec<V>> = vec![Vec::new(); n];
    let mut term_used = vec![false; n];
    let mut def_block = vec![u32::MAX; n];
    for (bi, b) in f.blocks.iter().enumerate() {
        for &v in &b.insts {
            def_block[v as usize] = bi as u32;
            for &a in f.insts[v as usize].args.as_slice() {
                if a != NOV {
                    users[a as usize].push(v);
                }
            }
        }
        for u in f.term_uses(bi as B) {
            term_used[u as usize] = true;
        }
    }
    let mut before: HashMap<V, Vec<V>> = HashMap::new();
    let mut after_phis: HashMap<u32, Vec<V>> = HashMap::new();
    let mut at_end: HashMap<u32, Vec<V>> = HashMap::new();
    let mut entry_new: Vec<V> = Vec::new();
    let mut changed = false;
    let mut replaced = vec![false; n];

    // (1) Extension hoisting through phis.
    for bi in 0..f.blocks.len() {
        let list = f.blocks[bi].insts.clone();
        for p in list {
            if f.insts[p as usize].op != Op::Phi || replaced[p as usize] {
                continue;
            }
            let pty = f.ty(p);
            if !(pty == Ty::I64 || pty == Ty::I32 || pty.is_vec()) {
                continue;
            }
            let args: Vec<V> = f.args(p).to_vec();
            let mut wrap: Option<(Op, Ty)> = None;
            let mut ok = true;
            for &a in &args {
                if a == p {
                    continue;
                }
                match f.op(a) {
                    Op::Zext | Op::Sext | Op::VecFrom => {
                        let it = f.ty(f.arg(a, 0));
                        if it == Ty::I1 {
                            ok = false;
                            break;
                        }
                        match wrap {
                            None => wrap = Some((f.op(a), it)),
                            Some(w) if w == (f.op(a), it) => {}
                            _ => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    Op::Const(_) | Op::Init(_) => {}
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            let Some((wop, it)) = wrap else { continue };
            if !ok {
                continue;
            }
            // Constants must survive the round trip; entry values of argument registers
            // qualify when nothing else looks at their upper bits.
            let mut inits: Vec<V> = Vec::new();
            for &a in &args {
                match f.op(a) {
                    Op::Const(c) => {
                        let fits = match wop {
                            Op::Zext => c & pty.mask() <= it.mask(),
                            Op::Sext => {
                                sext(c & it.mask(), it.bits()) as u64 & pty.mask() == c & pty.mask()
                            }
                            _ => c == 0,
                        };
                        if !fits {
                            ok = false;
                        }
                    }
                    Op::Init(l) => {
                        let arg_reg = arg_locs.contains(&l) && f.ty(a) == pty;
                        let narrow_uses = users[a as usize].iter().all(|&u| {
                            u == p
                                || (f.op(u) == Op::Trunc && f.ty(u) == it)
                                || (f.op(u) == Op::VecTo && f.ty(u) == it)
                        });
                        if !arg_reg || !narrow_uses || term_used[a as usize] || replaced[a as usize]
                        {
                            ok = false;
                        } else if !inits.contains(&a) {
                            inits.push(a);
                        }
                    }
                    _ => {}
                }
            }
            if !ok {
                continue;
            }
            let addr = f.insts[p as usize].addr;
            // Narrow entry values first.
            let mut init_map: HashMap<V, V> = HashMap::new();
            for a in inits {
                let Op::Init(l) = f.op(a) else { continue };
                let ni = f.add(Op::Init(l), it, &[], f.insts[a as usize].addr);
                let w = f.add(wop, pty, &[ni], f.insts[a as usize].addr);
                entry_new.push(ni);
                entry_new.push(w);
                f.hints
                    .push((ni, l, f.insts[a as usize].addr, crate::lift::HINT_ENTRY));
                f.replace(a, w);
                replaced[a as usize] = true;
                init_map.insert(a, ni);
            }
            let np = f.add_vec(Op::Phi, it, vec![NOV; args.len()], addr);
            let preds = f.blocks[bi].preds.clone();
            for (k, &a) in args.iter().enumerate() {
                let na = if a == p {
                    np
                } else if let Some(&ni) = init_map.get(&a) {
                    ni
                } else {
                    match f.op(a) {
                        Op::Const(c) => {
                            let cv = f.add(Op::Const(c & it.mask()), it, &[], addr);
                            match preds.get(k) {
                                Some(&pr) => at_end.entry(pr).or_default().push(cv),
                                None => entry_new.push(cv),
                            }
                            cv
                        }
                        _ => f.arg(a, 0),
                    }
                };
                f.insts[np as usize].args.as_mut_slice()[k] = na;
            }
            let w = f.add(wop, pty, &[np], addr);
            // The new phi takes the old one's place; the wrapper goes after the phis.
            before.entry(p).or_default().push(np);
            after_phis.entry(bi as u32).or_default().push(w);
            f.replace(p, w);
            replaced[p as usize] = true;
            // Carry naming hints over to the narrow phi.
            let hs: Vec<(V, u32, u64, u8)> = f.hints.iter().filter(|h| h.0 == p).cloned().collect();
            for h in hs {
                f.hints.push((np, h.1, h.2, h.3));
            }
            changed = true;
        }
    }

    // (2) Arithmetic (and entry values) whose every use truncates to the same width.
    for bi in 0..f.blocks.len() {
        let list = f.blocks[bi].insts.clone();
        for v in list {
            if replaced[v as usize] || term_used[v as usize] {
                continue;
            }
            let vty = f.ty(v);
            let op = f.op(v);
            if vty.is_vec() {
                // Float argument register read only as one scalar type.
                let Op::Init(l) = op else { continue };
                if !arg_locs.contains(&l) || users[v as usize].is_empty() {
                    continue;
                }
                let t0 = f.ty(users[v as usize][0]);
                if !t0.is_float()
                    || !users[v as usize]
                        .iter()
                        .all(|&u| f.op(u) == Op::VecTo && f.ty(u) == t0)
                {
                    continue;
                }
                let addr = f.insts[v as usize].addr;
                let ni = f.add(Op::Init(l), t0, &[], addr);
                entry_new.push(ni);
                f.hints.push((ni, l, addr, crate::lift::HINT_ENTRY));
                for u in users[v as usize].clone() {
                    f.replace(u, ni);
                    replaced[u as usize] = true;
                }
                changed = true;
                continue;
            }
            if vty != Ty::I64 && vty != Ty::I32 {
                continue;
            }
            let narrowable = match op {
                Op::Add
                | Op::Sub
                | Op::Mul
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::Neg
                | Op::Not
                | Op::Phi
                | Op::Select => true,
                Op::Shl => matches!(f.op(f.arg(v, 1)), Op::Const(_)),
                Op::Init(l) => arg_locs.contains(&l),
                _ => false,
            };
            if !narrowable || users[v as usize].is_empty() {
                continue;
            }
            let mut tt: Option<Ty> = None;
            let mut ok = true;
            for &u in &users[v as usize] {
                if f.op(u) == Op::Trunc && f.ty(u) != Ty::I1 {
                    match tt {
                        None => tt = Some(f.ty(u)),
                        Some(t) if t == f.ty(u) => {}
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                } else if u == v && op == Op::Phi {
                    // self-reference through the back edge
                } else {
                    ok = false;
                    break;
                }
            }
            let Some(nt) = tt else { continue };
            if !ok || nt.bits() >= vty.bits() {
                continue;
            }
            let addr = f.insts[v as usize].addr;
            let args: Vec<V> = f.args(v).to_vec();
            let nv = match op {
                Op::Init(l) => {
                    let ni = f.add(Op::Init(l), nt, &[], addr);
                    entry_new.push(ni);
                    f.hints.push((ni, l, addr, crate::lift::HINT_ENTRY));
                    ni
                }
                Op::Phi => {
                    let np = f.add_vec(Op::Phi, nt, vec![NOV; args.len()], addr);
                    let preds = f.blocks[bi].preds.clone();
                    for (k, &a) in args.iter().enumerate() {
                        let na = if a == v {
                            np
                        } else {
                            let t = f.add(Op::Trunc, nt, &[a], addr);
                            match preds.get(k) {
                                Some(&pr) => at_end.entry(pr).or_default().push(t),
                                None => entry_new.push(t),
                            }
                            t
                        };
                        f.insts[np as usize].args.as_mut_slice()[k] = na;
                    }
                    before.entry(v).or_default().push(np);
                    let hs: Vec<(V, u32, u64, u8)> =
                        f.hints.iter().filter(|h| h.0 == v).cloned().collect();
                    for h in hs {
                        f.hints.push((np, h.1, h.2, h.3));
                    }
                    np
                }
                Op::Select => {
                    let x = f.add(Op::Trunc, nt, &[args[1]], addr);
                    let y = f.add(Op::Trunc, nt, &[args[2]], addr);
                    let s = f.add(Op::Select, nt, &[args[0], x, y], addr);
                    before.entry(v).or_default().extend([x, y, s]);
                    s
                }
                Op::Shl => {
                    let Some(c) = f.cst(args[1]) else { continue };
                    if c >= nt.bits() as u64 {
                        continue;
                    }
                    let x = f.add(Op::Trunc, nt, &[args[0]], addr);
                    let k = f.add(Op::Const(c), nt, &[], addr);
                    let s = f.add(Op::Shl, nt, &[x, k], addr);
                    before.entry(v).or_default().extend([x, k, s]);
                    s
                }
                Op::Neg | Op::Not => {
                    let x = f.add(Op::Trunc, nt, &[args[0]], addr);
                    let s = f.add(op, nt, &[x], addr);
                    before.entry(v).or_default().extend([x, s]);
                    s
                }
                _ => {
                    let x = f.add(Op::Trunc, nt, &[args[0]], addr);
                    let y = f.add(Op::Trunc, nt, &[args[1]], addr);
                    let s = f.add(op, nt, &[x, y], addr);
                    before.entry(v).or_default().extend([x, y, s]);
                    s
                }
            };
            let us = users[v as usize].clone();
            for u in us {
                if u != v && f.op(u) == Op::Trunc {
                    f.replace(u, nv);
                    replaced[u as usize] = true;
                }
            }
            changed = true;
        }
    }
    if !changed {
        return false;
    }
    // Splice the new instructions into the block lists.
    for bi in 0..f.blocks.len() {
        let list = std::mem::take(&mut f.blocks[bi].insts);
        let mut out = Vec::with_capacity(list.len() + 8);
        if bi == 0 {
            out.append(&mut entry_new);
        }
        let mut phis_done = false;
        let mut pending_after = after_phis.remove(&(bi as u32)).unwrap_or_default();
        for v in list {
            if !phis_done && f.insts[v as usize].op != Op::Phi {
                phis_done = true;
                out.append(&mut pending_after);
            }
            if let Some(mut pre) = before.remove(&v) {
                out.append(&mut pre);
            }
            out.push(v);
        }
        out.append(&mut pending_after);
        if let Some(mut e) = at_end.remove(&(bi as u32)) {
            out.append(&mut e);
        }
        f.blocks[bi].insts = out;
    }
    f.compact();
    true
}

/// `(x + c1) == c2`, `(x - y) == 0`, `(x ^ y) == 0`: compare the operands directly when
/// the arithmetic result has no other use.
pub(crate) fn late_compares(f: &mut Func) -> bool {
    let uses = f.use_counts();
    let mut changed = false;
    for bi in 0..f.blocks.len() {
        let list = std::mem::take(&mut f.blocks[bi].insts);
        let mut out = Vec::with_capacity(list.len());
        for v in list {
            let op = f.insts[v as usize].op;
            if matches!(op, Op::Eq | Op::Ne) && f.args(v).len() == 2 {
                let (x, k) = (f.arg(v, 0), f.arg(v, 1));
                if let (Some(c), true, 1) = (f.cst(k), f.ty(x).is_int(), uses[x as usize]) {
                    let ty = f.ty(x);
                    match f.op(x) {
                        Op::Add => {
                            if let Some(c1) = f.cst(f.arg(x, 1)) {
                                if !matches!(f.op(f.arg(x, 1)), Op::Addr(_)) {
                                    let y = f.arg(x, 0);
                                    let nk = f.add(
                                        Op::Const(c.wrapping_sub(c1) & ty.mask()),
                                        ty,
                                        &[],
                                        f.insts[v as usize].addr,
                                    );
                                    out.push(nk);
                                    f.insts[v as usize].args = Args::new(&[y, nk]);
                                    changed = true;
                                }
                            }
                        }
                        Op::Sub | Op::Xor if c == 0 => {
                            let (y, z) = (f.arg(x, 0), f.arg(x, 1));
                            f.insts[v as usize].args = Args::new(&[y, z]);
                            changed = true;
                        }
                        _ => {}
                    }
                }
            }
            out.push(v);
        }
        f.blocks[bi].insts = out;
    }
    changed
}
