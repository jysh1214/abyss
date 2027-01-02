//! Differential test of the whole pipeline: the structured statement tree (exactly
//! what the printer receives) is executed by a small interpreter and the results are
//! compared with what the compiled functions of `tests/fixtures/quality.c` return
//! natively (values recorded from a host build of the same source).
//!
//! This checks lifting, SSA, simplification, variable coalescing, expression folding
//! and structuring for both architectures at -O0 and -O2. It does not check the
//! printer's choice of casts.

#[path = "../tests/common/mod.rs"]
mod common;

use crate::ast::*;
use crate::ir::*;
use crate::lift::abi;
use crate::opt::fold_bin;
use crate::{Arch, Context, TypeTable};
use std::collections::HashMap;

type R<T> = Result<T, String>;

enum Flow {
    Next,
    Break,
    Continue,
    Return(u64),
}

struct Machine<'a> {
    img: &'a common::Image,
    /// Fixture name when the hand-written debug information should be used.
    with_info: Option<&'a str>,
    mem: HashMap<u64, u8>,
    cache: HashMap<u64, std::rc::Rc<crate::api_impl::Built>>,
    steps: u64,
    depth: u32,
}

struct Frame {
    vars: HashMap<u32, u64>,
    sp: u64,
}

fn unsupported<T>(what: &str) -> R<T> {
    Err(format!("unsupported: {what}"))
}

impl<'a> Machine<'a> {
    fn new(img: &'a common::Image) -> Machine<'a> {
        Machine {
            img,
            with_info: None,
            mem: HashMap::new(),
            cache: HashMap::new(),
            steps: 0,
            depth: 0,
        }
    }

    fn rd8(&self, a: u64) -> u8 {
        match self.mem.get(&a) {
            Some(b) => *b,
            None => self.img.read(a, 1).map(|d| d[0]).unwrap_or(0),
        }
    }
    fn read(&self, a: u64, n: u64) -> u64 {
        let mut v = 0u64;
        for k in 0..n.min(8) {
            v |= (self.rd8(a.wrapping_add(k)) as u64) << (8 * k);
        }
        v
    }
    fn write(&mut self, a: u64, n: u64, v: u64) {
        for k in 0..n.min(8) {
            self.mem.insert(a.wrapping_add(k), (v >> (8 * k)) as u8);
        }
    }
    fn cstr(&self, a: u64) -> Vec<u8> {
        let mut s = Vec::new();
        let mut p = a;
        while s.len() < 4096 {
            let b = self.rd8(p);
            if b == 0 {
                break;
            }
            s.push(b);
            p += 1;
        }
        s
    }

    fn built(&mut self, addr: u64) -> R<std::rc::Rc<crate::api_impl::Built>> {
        if let Some(b) = self.cache.get(&addr) {
            return Ok(b.clone());
        }
        let f = self
            .img
            .funcs
            .iter()
            .find(|f| f.addr == addr)
            .ok_or_else(|| format!("no function at {addr:#x}"))?;
        let known = self.with_info.filter(|fx| {
            common::WITH_INFO
                .iter()
                .any(|(x, n)| x == fx && *n == f.name)
        });
        let b = match known {
            Some(fx) => {
                let ty = common::types();
                let info = common::debug_info(fx, &f.name, &ty);
                crate::api_impl::build(
                    self.img.arch,
                    self.img.code(f),
                    f.addr,
                    Some(&info),
                    &ty.t,
                    self.img,
                )
            }
            None => crate::api_impl::build(
                self.img.arch,
                self.img.code(f),
                f.addr,
                None,
                &TypeTable::default(),
                self.img,
            ),
        };
        let b = std::rc::Rc::new(b);
        self.cache.insert(addr, b.clone());
        Ok(b)
    }

    /// Call the function at `addr` with integer and float arguments.
    fn call(&mut self, addr: u64, ints: &[u64], fps: &[u64]) -> R<u64> {
        // Library functions the fixtures call.
        if let Some(name) = self.img.symbol_at(addr) {
            let n = name.trim_end_matches("@plt");
            if !self.img.funcs.iter().any(|f| f.addr == addr) {
                return match n {
                    "puts" | "printf" | "putchar" => Ok(0),
                    "atoi" => {
                        let s = self.cstr(*ints.first().unwrap_or(&0));
                        Ok(String::from_utf8_lossy(&s)
                            .trim()
                            .parse::<i64>()
                            .unwrap_or(0) as u64)
                    }
                    "strlen" => Ok(self.cstr(*ints.first().unwrap_or(&0)).len() as u64),
                    _ => unsupported(&format!("call to {n}")),
                };
            }
        }
        let b = self.built(addr)?;
        if self.depth > 64 {
            return Err("recursion too deep".into());
        }
        let abi = abi(self.img.arch);
        let mut fr = Frame {
            vars: HashMap::new(),
            sp: 0x7ff0_0000_0000u64 - (self.depth as u64) * 0x10_0000,
        };
        // Bind incoming argument registers to the variables that hold them.
        for (id, members) in b.low.var_members.iter().enumerate() {
            for &m in members {
                if let Op::Param(pi) = b.f.op(m) {
                    // Declared parameter: bound to its ABI register at entry.
                    let loc =
                        b.f.param_home
                            .iter()
                            .find(|x| x.0 == pi)
                            .map(|x| x.1)
                            .unwrap_or(u32::MAX);
                    let v = if let Some(k) = abi.int_args.iter().position(|&r| r == loc) {
                        ints.get(k).copied().unwrap_or(0)
                    } else {
                        let k = abi
                            .fp_args
                            .iter()
                            .position(|&r| LOC_FREG + r == loc)
                            .unwrap_or(usize::MAX);
                        fps.get(k).copied().unwrap_or(0)
                    };
                    let ty = b.f.ty(m);
                    fr.vars
                        .insert(id as u32, if ty.is_int() { v & ty.mask() } else { v });
                }
                if let Op::Init(l) = b.f.op(m) {
                    let ty = b.f.ty(m);
                    let v = if let Some(k) = abi.int_args.iter().position(|&r| r == l) {
                        ints.get(k).copied().unwrap_or(0xdead_0000 + k as u64)
                    } else if is_freg(l) {
                        match abi.fp_args.iter().position(|&r| r == l - LOC_FREG) {
                            Some(k) => fps.get(k).copied().unwrap_or(0),
                            None => 0,
                        }
                    } else {
                        0xbad0_0000 + l as u64
                    };
                    let v = if ty.bits() < 64 && ty.bits() > 0 {
                        v & ty.mask()
                    } else {
                        v
                    };
                    fr.vars.insert(id as u32, v);
                }
            }
        }
        self.depth += 1;
        let r = self.exec(&b, &b.body, &mut fr);
        self.depth -= 1;
        match r? {
            Flow::Return(v) => Ok(v),
            Flow::Next => Ok(0),
            _ => Err("break/continue escaped the function".into()),
        }
    }

    fn f64v(e: &Expr, v: u64) -> f64 {
        match e.ty {
            Ty::F16 => crate::half::to_f64(v as u16),
            Ty::BF16 => crate::half::bf16_to_f64(v as u16),
            Ty::F32 => f32::from_bits(v as u32) as f64,
            _ => f64::from_bits(v),
        }
    }
    fn fbits(ty: Ty, v: f64) -> u64 {
        match ty {
            Ty::F16 => crate::half::from_f64(v) as u64,
            Ty::BF16 => crate::half::bf16_from_f64(v) as u64,
            Ty::F32 => (v as f32).to_bits() as u64,
            _ => v.to_bits(),
        }
    }

    /// An atomic operation of the A extension or of Zabha, `__amoadd_w` and the like,
    /// as one thread sees it: returns what was there.
    fn amo(&mut self, name: &str, addr: u64, v: u64) -> Option<u64> {
        let (what, width) = name.strip_prefix("__amo")?.rsplit_once('_')?;
        let n: u64 = match width {
            "b" => 1,
            "h" => 2,
            "w" => 4,
            "d" => 8,
            _ => return None,
        };
        let bits = (n * 8) as u32;
        let mask = if n == 8 { u64::MAX } else { (1u64 << bits) - 1 };
        let old = self.read(addr, n);
        let v = v & mask;
        let (so, sv) = (sext(old, bits), sext(v, bits));
        let new = match what {
            "swap" => v,
            "add" => old.wrapping_add(v),
            "xor" => old ^ v,
            "and" => old & v,
            "or" => old | v,
            "min" => so.min(sv) as u64,
            "max" => so.max(sv) as u64,
            "minu" => old.min(v),
            "maxu" => old.max(v),
            _ => return None,
        };
        self.write(addr, n, new & mask);
        Some(old)
    }

    fn ev(&mut self, b: &crate::api_impl::Built, e: &Expr, fr: &mut Frame) -> R<u64> {
        self.steps += 1;
        if self.steps > 5_000_000 {
            return Err("step budget exhausted".into());
        }
        let ty = e.ty;
        let mask = |v: u64| if ty.is_int() { v & ty.mask() } else { v };
        macro_rules! arg {
            ($i:expr) => {
                self.ev(b, &e.args[$i], fr)?
            };
        }
        Ok(match e.op {
            Op::Var(v) => *fr.vars.get(&v).unwrap_or(&0x5555_aaaa_5555_aaaa),
            Op::Const(c) | Op::Addr(c) => c,
            Op::StackAddr(o) => fr.sp.wrapping_add(o as u64),
            Op::Undef => 0,
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Shl
            | Op::LShr
            | Op::AShr
            | Op::UDiv
            | Op::SDiv
            | Op::URem
            | Op::SRem => {
                let (x, y) = (arg!(0), arg!(1));
                if ty == Ty::I1 && matches!(e.op, Op::And | Op::Or | Op::Xor) {
                    return Ok(fold_bin(e.op, Ty::I8, x & 1, y & 1).unwrap_or(0) & 1);
                }
                match fold_bin(e.op, ty, x, y) {
                    Some(r) => mask(r),
                    None => return Err(format!("undefined {:?} of {x:#x}, {y:#x}", e.op)),
                }
            }
            Op::Eq | Op::Ne | Op::Slt | Op::Sle | Op::Ult | Op::Ule => {
                let (x, y) = (arg!(0), arg!(1));
                fold_bin(e.op, e.args[0].ty, x, y).ok_or("compare")?
            }
            Op::Rotl | Op::Rotr => {
                let (x, y) = (arg!(0), arg!(1));
                let bits = ty.bits();
                let n = (y % bits as u64) as u32;
                let x = x & ty.mask();
                let r = if n == 0 {
                    x
                } else if e.op == Op::Rotl {
                    (x << n) | (x >> (bits - n))
                } else {
                    (x >> n) | (x << (bits - n))
                };
                mask(r)
            }
            Op::MulHU => ((arg!(0) as u128 * arg!(1) as u128) >> 64) as u64,
            Op::MulHS => ((arg!(0) as i64 as i128 * arg!(1) as i64 as i128) >> 64) as u64,
            Op::MulHSU => ((arg!(0) as i64 as i128 * arg!(1) as u128 as i128) >> 64) as u64,
            Op::Neg => mask(arg!(0).wrapping_neg()),
            Op::Not => {
                if ty == Ty::I1 {
                    (arg!(0) & 1) ^ 1
                } else {
                    mask(!arg!(0))
                }
            }
            Op::LNot => (arg!(0) & 1) ^ 1,
            Op::SetVar(v) => {
                let x = self.ev(b, &e.args[0], fr)?;
                fr.vars.insert(v, x);
                x
            }
            Op::Seq => {
                let mut last = 0;
                for a in &e.args {
                    last = self.ev(b, a, fr)?;
                }
                last
            }
            Op::LAnd => {
                for a in &e.args {
                    if self.ev(b, a, fr)? & 1 == 0 {
                        return Ok(0);
                    }
                }
                1
            }
            Op::LOr => {
                for a in &e.args {
                    if self.ev(b, a, fr)? & 1 == 1 {
                        return Ok(1);
                    }
                }
                0
            }
            Op::Zext => arg!(0) & e.args[0].ty.mask(),
            Op::Sext => mask(sext(arg!(0), e.args[0].ty.bits()) as u64),
            Op::Trunc => mask(arg!(0)),
            Op::InsLow => {
                let m = e.args[1].ty.mask();
                (arg!(0) & !m) | (arg!(1) & m)
            }
            Op::Select => {
                let c = arg!(0);
                let (x, y) = (arg!(1), arg!(2));
                if c & 1 == 1 {
                    x
                } else {
                    y
                }
            }
            Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
                let (x, y) = (
                    Self::f64v(&e.args[0], arg!(0)),
                    Self::f64v(&e.args[1], arg!(1)),
                );
                let r = match e.op {
                    Op::FAdd => x + y,
                    Op::FSub => x - y,
                    Op::FMul => x * y,
                    _ => x / y,
                };
                Self::fbits(ty, r)
            }
            Op::FNeg => Self::fbits(ty, -Self::f64v(&e.args[0], arg!(0))),
            Op::FAbs => Self::fbits(ty, Self::f64v(&e.args[0], arg!(0)).abs()),
            Op::FSqrt => Self::fbits(ty, Self::f64v(&e.args[0], arg!(0)).sqrt()),
            Op::FEq | Op::FLt | Op::FLe | Op::FOne | Op::FUno => {
                let (x, y) = (
                    Self::f64v(&e.args[0], arg!(0)),
                    Self::f64v(&e.args[1], arg!(1)),
                );
                (match e.op {
                    Op::FEq => x == y,
                    Op::FLt => x < y,
                    Op::FLe => x <= y,
                    Op::FOne => x < y || x > y,
                    _ => x.is_nan() || y.is_nan(),
                }) as u64
            }
            Op::SToF => Self::fbits(ty, sext(arg!(0), e.args[0].ty.bits()) as f64),
            Op::UToF => Self::fbits(ty, (arg!(0) & e.args[0].ty.mask()) as f64),
            Op::FToS => mask(Self::f64v(&e.args[0], arg!(0)) as i64 as u64),
            Op::FToU => mask(Self::f64v(&e.args[0], arg!(0)) as u64),
            Op::FConv => Self::fbits(ty, Self::f64v(&e.args[0], arg!(0))),
            Op::Bitcast | Op::VecFrom => arg!(0),
            Op::VecTo => {
                let v = arg!(0);
                if ty.bits() < 64 {
                    v & ((1u64 << ty.bits()) - 1)
                } else {
                    v
                }
            }
            Op::Load => {
                if ty.is_vec() || ty == Ty::F80 {
                    return unsupported("vector load");
                }
                let a = arg!(0);
                self.read(a, ty.bytes())
            }
            Op::Call => {
                let Some(t) = e.args[0].as_const() else {
                    return unsupported("indirect call");
                };
                if b.f.syscalls.contains(&e.src) {
                    return unsupported("syscall");
                }
                let mut ints = Vec::new();
                let mut fps = Vec::new();
                for a in &e.args[1..] {
                    let v = self.ev(b, a, fr)?;
                    if a.ty.is_float() || a.ty.is_vec() {
                        fps.push(v);
                    } else {
                        // Narrow arguments travel extended the way the ABI says.
                        ints.push(if a.ty.bits() < 64 {
                            sext(v, a.ty.bits()) as u64
                        } else {
                            v
                        });
                    }
                }
                let r = self.call(t, &ints, &fps)?;
                if ty.is_int() {
                    r & ty.mask()
                } else {
                    r
                }
            }
            Op::Intrin(n) | Op::IntrinSE(n) => {
                let name = b.f.strs[n as usize].as_str();
                // Rounding to an integer, in double and (with an f at the end) single
                // precision. The rounding mode of the machine is the default one.
                let round = |x: f64| -> Option<f64> {
                    Some(match name.strip_suffix('f').unwrap_or(name) {
                        "roundeven" | "rint" | "nearbyint" => x.round_ties_even(),
                        "trunc" => x.trunc(),
                        "floor" => x.floor(),
                        "ceil" => x.ceil(),
                        "round" => x.round(),
                        _ => return None,
                    })
                };
                match name {
                    "fma" | "fmaf" => {
                        let (x, y, z) = (
                            Self::f64v(&e.args[0], arg!(0)),
                            Self::f64v(&e.args[1], arg!(1)),
                            Self::f64v(&e.args[2], arg!(2)),
                        );
                        Self::fbits(ty, x.mul_add(y, z))
                    }
                    // Counting: defined for zero, as the instructions are.
                    "__builtin_clzl" => arg!(0).leading_zeros() as u64,
                    "__builtin_ctzl" => arg!(0).trailing_zeros() as u64,
                    "__builtin_popcountl" => arg!(0).count_ones() as u64,
                    "__builtin_clz" => (arg!(0) as u32).leading_zeros() as u64,
                    "__builtin_ctz" => (arg!(0) as u32).trailing_zeros() as u64,
                    "__builtin_popcount" => (arg!(0) as u32).count_ones() as u64,
                    "__builtin_bswap64" => arg!(0).swap_bytes(),
                    "__orc_b" => {
                        let x = arg!(0);
                        (0..8).fold(0u64, |r, k| {
                            if (x >> (8 * k)) & 0xff != 0 {
                                r | 0xff << (8 * k)
                            } else {
                                r
                            }
                        })
                    }
                    // One thread runs: ordering memory accesses does nothing.
                    "__fence" | "__fence_tso" => 0,
                    // Carry-less multiplication: low half, high half, and the product
                    // shifted right by one less than a register.
                    "__clmul" | "__clmulh" | "__clmulr" => {
                        let (x, y) = (arg!(0), arg!(1));
                        let mut r = 0u128;
                        for k in 0..64 {
                            if (y >> k) & 1 == 1 {
                                r ^= (x as u128) << k;
                            }
                        }
                        match name {
                            "__clmul" => r as u64,
                            "__clmulh" => (r >> 64) as u64,
                            _ => (r >> 63) as u64,
                        }
                    }
                    _ if name.starts_with("__amocas_") && e.args.len() == 3 => {
                        let n: u64 = match &name[9..] {
                            "b" => 1,
                            "h" => 2,
                            "w" => 4,
                            _ => 8,
                        };
                        let mask = if n == 8 { u64::MAX } else { (1u64 << (n * 8)) - 1 };
                        let (a, want, new) = (arg!(0), arg!(1) & mask, arg!(2) & mask);
                        let old = self.read(a, n);
                        if old == want {
                            self.write(a, n, new);
                        }
                        old
                    }
                    _ if name.starts_with("__amo") && e.args.len() == 2 => {
                        let (a, x) = (arg!(0), arg!(1));
                        match self.amo(name, a, x) {
                            Some(old) => old,
                            None => return unsupported(name),
                        }
                    }
                    "fminf16" | "fmaxf16" => {
                        let (x, y) = (
                            Self::f64v(&e.args[0], arg!(0)),
                            Self::f64v(&e.args[1], arg!(1)),
                        );
                        Self::fbits(ty, if name == "fminf16" { x.min(y) } else { x.max(y) })
                    }
                    "fmaf16" => {
                        let (x, y, z) = (
                            Self::f64v(&e.args[0], arg!(0)),
                            Self::f64v(&e.args[1], arg!(1)),
                            Self::f64v(&e.args[2], arg!(2)),
                        );
                        Self::fbits(ty, x.mul_add(y, z))
                    }
                    "fminimum" | "fminimumf" | "fmaximum" | "fmaximumf" => {
                        let (x, y) = (
                            Self::f64v(&e.args[0], arg!(0)),
                            Self::f64v(&e.args[1], arg!(1)),
                        );
                        let r = if x.is_nan() || y.is_nan() {
                            f64::NAN
                        } else if name.starts_with("fmin") {
                            x.min(y)
                        } else {
                            x.max(y)
                        };
                        Self::fbits(ty, r)
                    }
                    _ if e.op == Op::IntrinSE(n) && name != "rint" && name != "nearbyint" => {
                        return unsupported(name)
                    }
                    _ => match e.args.first() {
                        Some(a0) if e.args.len() == 1 && a0.ty.is_float() => {
                            let x = Self::f64v(a0, arg!(0));
                            match round(x) {
                                Some(r) => Self::fbits(ty, r),
                                None => return unsupported(name),
                            }
                        }
                        _ => return unsupported(name),
                    },
                }
            }
            op => return unsupported(&format!("{op:?}")),
        })
    }

    fn exec(&mut self, b: &crate::api_impl::Built, nodes: &[Node], fr: &mut Frame) -> R<Flow> {
        for n in nodes {
            self.steps += 1;
            if self.steps > 5_000_000 {
                return Err("step budget exhausted".into());
            }
            match &n.s {
                Stmt::Assign(v, e) => {
                    let x = self.ev(b, e, fr)?;
                    fr.vars.insert(*v, x);
                }
                Stmt::Store(a, val) => {
                    if val.ty.is_vec() || val.ty == Ty::F80 {
                        return unsupported("vector store");
                    }
                    let addr = self.ev(b, a, fr)?;
                    let x = self.ev(b, val, fr)?;
                    self.write(addr, val.ty.bytes(), x);
                }
                Stmt::Eval(e) => {
                    self.ev(b, e, fr)?;
                }
                Stmt::If(c, t, f) => {
                    let branch = if self.ev(b, c, fr)? & 1 == 1 { t } else { f };
                    match self.exec(b, branch, fr)? {
                        Flow::Next => {}
                        other => return Ok(other),
                    }
                }
                Stmt::Loop(body) => loop {
                    match self.exec(b, body, fr)? {
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        _ => {}
                    }
                },
                Stmt::While(c, body) => {
                    while self.ev(b, c, fr)? & 1 == 1 {
                        match self.exec(b, body, fr)? {
                            Flow::Break => break,
                            Flow::Return(v) => return Ok(Flow::Return(v)),
                            _ => {}
                        }
                    }
                }
                Stmt::DoWhile(body, c) => loop {
                    match self.exec(b, body, fr)? {
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        _ => {}
                    }
                    if self.ev(b, c, fr)? & 1 == 0 {
                        break;
                    }
                },
                Stmt::DoStep(body, steps, c) => loop {
                    match self.exec(b, body, fr)? {
                        Flow::Break => break,
                        Flow::Return(v) => return Ok(Flow::Return(v)),
                        _ => {}
                    }
                    self.exec(b, steps, fr)?;
                    if let Some(c) = c {
                        if self.ev(b, c, fr)? & 1 == 0 {
                            break;
                        }
                    }
                },
                Stmt::For(init, c, step, body) => {
                    if let Some(i) = init {
                        self.exec(b, std::slice::from_ref(&**i), fr)?;
                    }
                    while self.ev(b, c, fr)? & 1 == 1 {
                        match self.exec(b, body, fr)? {
                            Flow::Break => break,
                            Flow::Return(v) => return Ok(Flow::Return(v)),
                            _ => {}
                        }
                        if let Some(s) = step {
                            self.exec(b, std::slice::from_ref(&**s), fr)?;
                        }
                    }
                }
                Stmt::Switch(idx, arms) => {
                    let v = self.ev(b, idx, fr)?;
                    let arm = arms
                        .iter()
                        .find(|a| a.cases.contains(&v))
                        .or_else(|| arms.iter().find(|a| a.default));
                    if let Some(a) = arm {
                        match self.exec(b, &a.body, fr)? {
                            Flow::Break | Flow::Next => {}
                            other => return Ok(other),
                        }
                    }
                }
                Stmt::Break => return Ok(Flow::Break),
                Stmt::Continue => return Ok(Flow::Continue),
                Stmt::Return(None) => return Ok(Flow::Return(0)),
                Stmt::Return(Some(e)) => {
                    let v = self.ev(b, e, fr)?;
                    return Ok(Flow::Return(v));
                }
                Stmt::Label(_) => {}
                Stmt::Goto(_) => return unsupported("goto"),
                Stmt::IndJump(_) => return unsupported("computed goto"),
                Stmt::Asm { .. } => return unsupported("asm"),
                Stmt::Unreachable => return Err("reached unreachable code".into()),
            }
        }
        Ok(Flow::Next)
    }
}

const BUF: u64 = 0x6000_0000;

/// Run the scenario of the native driver and return (label, value) pairs in the same
/// order; `Err` entries are functions the interpreter cannot execute (SIMD, gotos).
fn scenario<'a>(img: &'a common::Image, with_info: Option<&'a str>) -> Vec<(&'static str, R<u64>)> {
    let mut m = Machine::new(img);
    m.with_info = with_info;
    let addr = |name: &str| {
        img.func(name)
            .map(|f| f.addr)
            .unwrap_or_else(|| panic!("no {name}"))
    };
    let sym = |name: &str| -> u64 {
        // Data symbols are not in `funcs`; find them through the symbol lookup.
        for a in (0..0x40_0000u64).step_by(4) {
            if img.symbol_at(a).as_deref() == Some(name) {
                return a;
            }
        }
        panic!("no symbol {name}")
    };
    // struct pt pts[11]
    let pts = BUF;
    for i in 0..11i64 {
        m.write(pts + 8 * i as u64, 4, (i * 3 - 4) as u64);
        m.write(pts + 8 * i as u64 + 4, 4, (7 - i) as u64);
    }
    let arr = BUF + 0x100;
    for (i, v) in [4i64, -1, 9, 2, -8, 9].iter().enumerate() {
        m.write(arr + 4 * i as u64, 4, *v as u64);
    }
    let tab = BUF + 0x200;
    for (i, v) in [10i64, 200, 3000, -40000, 5].iter().enumerate() {
        m.write(tab + 8 * i as u64, 8, *v as u64);
    }
    let dv = BUF + 0x300;
    for (i, v) in [1.0f64, 2.5, 4.0, -0.5].iter().enumerate() {
        m.write(dv + 8 * i as u64, 8, v.to_bits());
    }
    // n1 -> n2 -> n3
    let (n1, n2, n3) = (BUF + 0x400, BUF + 0x420, BUF + 0x440);
    for (n, next, val, tag) in [(n1, n2, 5u64, 1u64), (n2, n3, 7, 0), (n3, 0, 100, 1)] {
        m.write(n, 8, next);
        m.write(n + 8, 8, val);
        m.write(n + 16, 1, tag);
    }
    let s_a = BUF + 0x500;
    m.write(s_a, 2, b'A' as u64);
    let s_hello = BUF + 0x510;
    for (i, c) in b"hello\0".iter().enumerate() {
        m.write(s_hello + i as u64, 1, *c as u64);
    }
    let g_counter = sym("g_counter");
    let g_table = sym("g_table");
    let mut out: Vec<(&'static str, R<u64>)> = Vec::new();
    let i = |v: i64| v as u64;
    let call = |m: &mut Machine,
                out: &mut Vec<(&'static str, R<u64>)>,
                label: &'static str,
                f: &str,
                ints: &[u64],
                fps: &[u64]| {
        m.steps = 0;
        let r = m.call(addr(f), ints, fps);
        out.push((label, r));
    };
    call(&mut m, &mut out, "arith(3,4,5)", "arith", &[3, 4, 5], &[]);
    call(
        &mut m,
        &mut out,
        "arith(-7,2,9)",
        "arith",
        &[i(-7), 2, 9],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "arith64(100,37)",
        "arith64",
        &[100, 37],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "arith64(-5,-9)",
        "arith64",
        &[i(-5), i(-9)],
        &[],
    );
    call(&mut m, &mut out, "mix32", "mix32", &[0x1234, 0xff00ff], &[]);
    for v in [-5i64, 0, 5, 50, 500] {
        call(&mut m, &mut out, "classify", "classify", &[i(v)], &[]);
    }
    call(
        &mut m,
        &mut out,
        "early_ret(0,1)",
        "early_ret",
        &[0, 1],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "early_ret(A,0)",
        "early_ret",
        &[s_a, 0],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "early_ret(A,3)",
        "early_ret",
        &[s_a, 3],
        &[],
    );
    call(&mut m, &mut out, "sum_pts(0)", "sum_pts", &[pts, 0], &[]);
    call(&mut m, &mut out, "sum_pts(1)", "sum_pts", &[pts, 1], &[]);
    call(&mut m, &mut out, "sum_pts(5)", "sum_pts", &[pts, 5], &[]);
    call(
        &mut m,
        &mut out,
        "sum_pts_vec(5)",
        "sum_pts_vec",
        &[pts, 5],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "sum_pts_vec(11)",
        "sum_pts_vec",
        &[pts, 11],
        &[],
    );
    call(&mut m, &mut out, "nested(3,4)", "nested", &[3, 4], &[]);
    call(&mut m, &mut out, "nested(0,5)", "nested", &[0, 5], &[]);
    call(&mut m, &mut out, "nested(6,2)", "nested", &[6, 2], &[]);
    call(
        &mut m,
        &mut out,
        "find_first(9)",
        "find_first",
        &[arr, 6, 9],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "find_first(2)",
        "find_first",
        &[arr, 6, 2],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "find_first(77)",
        "find_first",
        &[arr, 6, 77],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "find_first(n0)",
        "find_first",
        &[arr, 0, 4],
        &[],
    );
    for k in -1i64..=6 {
        call(
            &mut m,
            &mut out,
            "dense_switch",
            "dense_switch",
            &[i(k), i(10 + k)],
            &[],
        );
    }
    out.push(("g_counter", Ok(m.read(g_counter, 4))));
    for v in [1i64, 100, 10000, -7, 5] {
        call(
            &mut m,
            &mut out,
            "sparse_switch",
            "sparse_switch",
            &[i(v)],
            &[],
        );
    }
    call(&mut m, &mut out, "list_sum", "list_sum", &[n1], &[]);
    call(&mut m, &mut out, "list_sum(0)", "list_sum", &[0], &[]);
    m.steps = 0;
    let r = m.call(addr("set_pt"), &[pts, 41, i(-42)], &[]);
    out.push(("set_pt.x", r.clone().map(|_| m.read(pts, 4))));
    out.push(("set_pt.y", r.map(|_| m.read(pts + 4, 4))));
    call(&mut m, &mut out, "index64(1)", "index64", &[tab, 1], &[]);
    call(&mut m, &mut out, "index64(3)", "index64", &[tab, 3], &[]);
    call(&mut m, &mut out, "fact(1)", "fact", &[1], &[]);
    call(&mut m, &mut out, "fact(5)", "fact", &[5], &[]);
    call(&mut m, &mut out, "fact(12)", "fact", &[12], &[]);
    call(&mut m, &mut out, "fib(1)", "fib", &[1], &[]);
    call(&mut m, &mut out, "fib(10)", "fib", &[10], &[]);
    call(
        &mut m,
        &mut out,
        "many_args",
        "many_args",
        &[1, 2, 3, 4, 5, 6],
        &[],
    );
    call(&mut m, &mut out, "call_many(7)", "call_many", &[7], &[]);
    call(&mut m, &mut out, "bump(5)", "bump", &[5], &[]);
    call(&mut m, &mut out, "bump(-2)", "bump", &[i(-2)], &[]);
    out.push(("g_table3", Ok(m.read(g_table + 24, 8))));
    call(
        &mut m,
        &mut out,
        "cmp_signed(-1,1)",
        "cmp_signed",
        &[i(-1), 1],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "cmp_signed(1,-1)",
        "cmp_signed",
        &[1, i(-1)],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "cmp_unsigned(-1,1)",
        "cmp_unsigned",
        &[i(-1), 1],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "cmp_unsigned(1,-1)",
        "cmp_unsigned",
        &[1, i(-1)],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "in_range(5)",
        "in_range",
        &[5, 1, 10],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "in_range(0)",
        "in_range",
        &[0, 1, 10],
        &[],
    );
    call(
        &mut m,
        &mut out,
        "in_range(10)",
        "in_range",
        &[10, 1, 10],
        &[],
    );
    call(&mut m, &mut out, "widen", "widen", &[i(-1), i(-1)], &[]);
    call(&mut m, &mut out, "narrow", "narrow", &[0x1_0000_0003], &[]);
    call(
        &mut m,
        &mut out,
        "scale",
        "scale",
        &[],
        &[2.0f64.to_bits(), 3.5f64.to_bits()],
    );
    call(&mut m, &mut out, "avg(3)", "avg", &[dv, 3], &[]);
    call(&mut m, &mut out, "avg(4)", "avg", &[dv, 4], &[]);
    call(&mut m, &mut out, "avg(0)", "avg", &[dv, 0], &[]);
    call(
        &mut m,
        &mut out,
        "fcmp(1,2)",
        "fcmp",
        &[],
        &[1.0f64.to_bits(), 2.0f64.to_bits()],
    );
    call(
        &mut m,
        &mut out,
        "fcmp(2,1)",
        "fcmp",
        &[],
        &[2.0f64.to_bits(), 1.0f64.to_bits()],
    );
    call(
        &mut m,
        &mut out,
        "fcmp(2,2)",
        "fcmp",
        &[],
        &[2.0f64.to_bits(), 2.0f64.to_bits()],
    );
    call(&mut m, &mut out, "local_array(3)", "local_array", &[3], &[]);
    call(
        &mut m,
        &mut out,
        "local_array(-1)",
        "local_array",
        &[i(-1)],
        &[],
    );
    call(&mut m, &mut out, "my_strlen", "my_strlen", &[s_hello], &[]);
    call(&mut m, &mut out, "logic(1,1,0)", "logic", &[1, 1, 0], &[]);
    call(
        &mut m,
        &mut out,
        "logic(-6,0,0)",
        "logic",
        &[i(-6), 0, 0],
        &[],
    );
    call(&mut m, &mut out, "logic(0,0,7)", "logic", &[0, 0, 7], &[]);
    call(&mut m, &mut out, "logic(0,0,0)", "logic", &[0, 0, 0], &[]);
    out
}

/// What a host build of quality.c returns for the same scenario. Floats as text;
/// integers are compared in their low `bits`.
enum Want {
    I(i64, u32),
    F(f64),
}

fn expected() -> Vec<(&'static str, Want)> {
    use Want::*;
    vec![
        ("arith(3,4,5)", I(28, 32)),
        ("arith(-7,2,9)", I(-40, 32)),
        ("arith64(100,37)", I(302, 64)),
        ("arith64(-5,-9)", I(-25, 64)),
        ("mix32", I(2238163, 32)),
        ("classify", I(-1, 32)),
        ("classify", I(0, 32)),
        ("classify", I(1, 32)),
        ("classify", I(2, 32)),
        ("classify", I(3, 32)),
        ("early_ret(0,1)", I(-1, 32)),
        ("early_ret(A,0)", I(-2, 32)),
        ("early_ret(A,3)", I(68, 32)),
        ("sum_pts(0)", I(0, 32)),
        ("sum_pts(1)", I(-28, 32)),
        ("sum_pts(5)", I(20, 32)),
        ("sum_pts_vec(5)", I(20, 32)),
        ("sum_pts_vec(11)", I(-88, 32)),
        ("nested(3,4)", I(18, 64)),
        ("nested(0,5)", I(0, 64)),
        ("nested(6,2)", I(15, 64)),
        ("find_first(9)", I(2, 32)),
        ("find_first(2)", I(3, 32)),
        ("find_first(77)", I(6, 32)),
        ("find_first(n0)", I(0, 32)),
        ("dense_switch", I(0, 32)),
        ("dense_switch", I(11, 32)),
        ("dense_switch", I(22, 32)),
        ("dense_switch", I(9, 32)),
        ("dense_switch", I(8, 32)),
        ("dense_switch", I(56, 32)),
        ("dense_switch", I(-15, 32)),
        ("dense_switch", I(0, 32)),
        ("g_counter", I(-2, 32)),
        ("sparse_switch", I(10, 32)),
        ("sparse_switch", I(20, 32)),
        ("sparse_switch", I(30, 32)),
        ("sparse_switch", I(40, 32)),
        ("sparse_switch", I(-1, 32)),
        ("list_sum", I(105, 64)),
        ("list_sum(0)", I(0, 64)),
        ("set_pt.x", I(41, 32)),
        ("set_pt.y", I(-42, 32)),
        ("index64(1)", I(3200, 64)),
        ("index64(3)", I(-39995, 64)),
        ("fact(1)", I(1, 32)),
        ("fact(5)", I(120, 32)),
        ("fact(12)", I(479001600, 32)),
        ("fib(1)", I(1, 32)),
        ("fib(10)", I(55, 32)),
        ("many_args", I(91, 32)),
        ("call_many(7)", I(120, 32)),
        ("bump(5)", I(3, 32)),
        ("bump(-2)", I(1, 32)),
        ("g_table3", I(1, 64)),
        ("cmp_signed(-1,1)", I(1, 32)),
        ("cmp_signed(1,-1)", I(0, 32)),
        ("cmp_unsigned(-1,1)", I(0, 32)),
        ("cmp_unsigned(1,-1)", I(1, 32)),
        ("in_range(5)", I(1, 32)),
        ("in_range(0)", I(0, 32)),
        ("in_range(10)", I(0, 32)),
        ("widen", I(4294967294, 64)),
        ("narrow", I(6, 32)),
        ("scale", F(8.5)),
        ("avg(3)", F(2.5)),
        ("avg(4)", F(1.75)),
        ("avg(0)", F(0.0)),
        ("fcmp(1,2)", I(-1, 32)),
        ("fcmp(2,1)", I(1, 32)),
        ("fcmp(2,2)", I(0, 32)),
        ("local_array(3)", I(96, 32)),
        ("local_array(-1)", I(1776, 32)),
        ("my_strlen", I(5, 64)),
        ("logic(1,1,0)", I(1, 32)),
        ("logic(-6,0,0)", I(2, 32)),
        ("logic(0,0,7)", I(2, 32)),
        ("logic(0,0,0)", I(0, 32)),
    ]
}

fn differential(fixture: &str, min_checked: usize) {
    differential_with(fixture, min_checked, false);
    // Again with the hand-written debug information for the functions that have it
    // (declared parameters, typed variables): same results.
    differential_with(fixture, min_checked, true);
}

fn differential_with(fixture: &str, min_checked: usize, info: bool) {
    let path = format!("{}/tests/fixtures/{fixture}", env!("CARGO_MANIFEST_DIR"));
    let img = common::Image::load(&path).expect("fixture");
    assert!(matches!(img.arch, Arch::X86_64 | Arch::Riscv64));
    let got = scenario(&img, if info { Some(fixture) } else { None });
    let want = expected();
    assert_eq!(
        got.len(),
        want.len(),
        "scenario and expectations out of step"
    );
    let mut checked = 0;
    let mut skipped: Vec<String> = Vec::new();
    let mut wrong: Vec<String> = Vec::new();
    for ((label, g), (wl, w)) in got.iter().zip(want.iter()) {
        assert_eq!(label, wl);
        match g {
            Err(e) if e.starts_with("unsupported") => skipped.push(format!("{label}: {e}")),
            Err(e) => wrong.push(format!("{label}: {e}")),
            Ok(v) => {
                let ok = match w {
                    Want::I(x, bits) => {
                        let m = if *bits == 64 {
                            u64::MAX
                        } else {
                            (1u64 << bits) - 1
                        };
                        (*v & m) == (*x as u64 & m)
                    }
                    Want::F(x) => f64::from_bits(*v) == *x,
                };
                checked += 1;
                if !ok {
                    let shown = match w {
                        Want::I(x, _) => format!("{x}"),
                        Want::F(x) => format!("{x}"),
                    };
                    wrong.push(format!("{label}: got {v:#x} ({}), want {shown}", *v as i64));
                }
            }
        }
    }
    println!(
        "{fixture} (debug info: {info}): {checked} results checked, {} skipped {:?}",
        skipped.len(),
        skipped
    );
    assert!(
        wrong.is_empty(),
        "{fixture}: wrong results:\n{}",
        wrong.join("\n")
    );
    assert!(
        checked >= min_checked,
        "{fixture}: only {checked} results could be checked"
    );
}

/// A C literal as the cases file writes it: `0xff00ull`, `-5`, `2.5`.
fn c_literal(s: &str, float: bool) -> u64 {
    let s = s.trim();
    if float {
        return s.parse::<f64>().unwrap_or_else(|_| panic!("float {s}")).to_bits();
    }
    let t = s.trim_end_matches(['u', 'l', 'U', 'L']);
    let (neg, t) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let v = match t.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16),
        None => t.parse::<u64>(),
    }
    .unwrap_or_else(|_| panic!("integer {s}"));
    if neg {
        v.wrapping_neg()
    } else {
        v
    }
}

/// Every line of `tests/fixtures/<expect>`: the function it names, decompiled from
/// `img` and run on the arguments it names, returns the value it names (what the same
/// source built for the host returned; written by `build.sh`). A function whose name
/// starts with `f_` takes its arguments as doubles.
fn host_cases(img: &common::Image, m: &mut Machine, expect: &str, at_least: usize) {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let expect = std::fs::read_to_string(format!("{dir}/{expect}")).expect("expected results");
    let addr = |name: &str| img.func(name).map(|f| f.addr).unwrap_or_else(|| panic!("no {name}"));
    let mut checked = 0;
    let mut wrong: Vec<String> = Vec::new();
    for line in expect.lines() {
        // name <TAB> arguments <TAB> I or F <TAB> value
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 4, "{line}");
        let float_args = f[0].starts_with("f_");
        let args: Vec<u64> = f[1].split(',').map(|a| c_literal(a, float_args)).collect();
        let got = if float_args {
            m.call(addr(f[0]), &[], &args)
        } else {
            m.call(addr(f[0]), &args, &[])
        };
        let got = got.unwrap_or_else(|e| panic!("{}({}): {e}", f[0], f[1]));
        let ok = if f[2] == "F" {
            f64::from_bits(got) == f[3].parse::<f64>().expect("float")
        } else {
            // Without debug information the result may be seen as a narrower type
            // than the source declares: then its extension is the full value.
            let want = f[3].parse::<u64>().expect("integer");
            got == want
                || [8u32, 16, 32].iter().any(|&w| {
                    let m = (1u64 << w) - 1;
                    got == want & m && (sext(got, w) as u64 == want || got == want)
                })
        };
        checked += 1;
        if !ok {
            wrong.push(format!("{}({}): got {got:#x}, want {}", f[0], f[1], f[3]));
        }
    }
    assert!(wrong.is_empty(), "wrong results:\n{}", wrong.join("\n"));
    assert!(checked >= at_least, "only {checked} cases");
}

/// The scalar extensions of the RVA23 profile: every function of
/// `tests/fixtures/rva23.c`, built with `-march=rva23u64`, returns what the same source
/// built for the host returned (`rva23.expect`).
#[test]
fn rva23_computes_what_the_host_computes() {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let img = common::Image::load(&format!("{dir}/b_rv_rva23")).expect("fixture");
    let mut m = Machine::new(&img);
    host_cases(&img, &mut m, "rva23.expect", 82);
    let addr = |name: &str| img.func(name).map(|f| f.addr).unwrap_or_else(|| panic!("no {name}"));

    // Bytes and halfwords through the compressed loads and stores of Zcb.
    let p = BUF;
    for (k, v) in [10u64, 20, 30, 40].iter().enumerate() {
        m.write(p + k as u64, 1, *v);
    }
    assert_eq!(m.call(addr("b_bytes"), &[p], &[]), Ok(20 + 30 * 3));
    let (h, q) = (BUF + 0x40, BUF + 0x80);
    m.write(h + 2, 2, 0xfff0); // p[1] = -16
    m.write(q, 2, 0xffff); // q[0] = 65535
    assert_eq!(m.call(addr("b_halves"), &[h, q], &[]).map(|v| v as i32), Ok(-16 - 65535));
    m.call(addr("b_store"), &[p, q, 0x1234], &[]).expect("b_store");
    assert_eq!((m.read(p + 3, 1), m.read(q + 2, 2)), (0x34, 0x2468));

    // Half precision in memory: 0x3e00 is 1.5, and 2.75 is 0x4180.
    let h = BUF + 0x100;
    m.write(h + 2, 2, 0x3e00);
    assert_eq!(m.call(addr("h_load"), &[h], &[]).map(f64::from_bits), Ok(1.5));
    m.call(addr("h_store"), &[h], &[2.75f64.to_bits()]).expect("h_store");
    assert_eq!(m.read(h + 4, 2), 0x4180);
}

/// What the profile leaves optional outside the vector extension: every function of
/// `tests/fixtures/rva23opt.c`, built with Zbc, Zfh, Zfbfmin, Zabha and Zacas, returns
/// what the same source built for the host returned (`rva23opt.expect`).
#[test]
fn rva23_options_compute_what_the_host_computes() {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let img = common::Image::load(&format!("{dir}/b_rv_rva23opt")).expect("fixture");
    let mut m = Machine::new(&img);
    host_cases(&img, &mut m, "rva23opt.expect", 61);
}

#[test]
fn riscv_o2_for_rva23_computes_what_the_binary_computes() {
    // quality.c once more, built for the whole profile: loops become vector code,
    // which the interpreter does not run; everything else must give the same results.
    differential_with("q_rv_rva23", 60, false);
}

#[test]
fn x86_o0_computes_what_the_binary_computes() {
    differential("q_x86_O0", 78);
}

#[test]
fn x86_o2_computes_what_the_binary_computes() {
    differential("q_x86_O2", 74);
}

#[test]
fn riscv_o0_computes_what_the_binary_computes() {
    differential("q_rv_O0", 78);
}

#[test]
fn riscv_o2_computes_what_the_binary_computes() {
    differential("q_rv_O2", 78);
}
