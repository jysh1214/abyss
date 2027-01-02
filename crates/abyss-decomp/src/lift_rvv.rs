//! RISC-V vector extension: every instruction is kept as an operation named after it
//! (`vadd_vv(a, b, vl)`), with `vl` as an explicit operand. What the operation computes
//! depends on the element type set by the last `vsetvli`, which is not tracked: its
//! name carries it (`vsetvli_e8_m1_ta_ma(n)`), and the value it returns is the `vl` the
//! operations that follow take.

use crate::cfg::{Cfg, End};
use crate::dis::{Dec, Raw};
use crate::ir::*;
use crate::lift::Lifter;
use crate::rv::RvInsn;
use crate::rvv::{self, VArg, VKind};
use crate::InsnKind;

/// The type setting in force after `d`, given the one before it (`None`: not known).
fn type_after(d: &Dec, before: Option<u16>) -> Option<u16> {
    match &d.raw {
        Raw::Rv(i) if i.op.is_vector() => match rvv::decode(i.raw) {
            Some(v) if v.kind == VKind::Config => match v.args.get(1) {
                Some(VArg::VType(z)) => Some(*z),
                _ => None,
            },
            _ => before,
        },
        // A call leaves it as the callee had it.
        _ if matches!(d.kind, InsnKind::Call | InsnKind::IndirectCall) => None,
        _ => before,
    }
}

/// The type setting (`vtype`) at the start of every block, where every way into the
/// block agrees on it.
pub(crate) fn types_at_blocks(decs: &[Dec], cfg: &Cfg) -> Vec<Option<u16>> {
    #[derive(Clone, Copy, PartialEq)]
    enum S {
        Unreached,
        Known(u16),
        Unknown,
    }
    let n = cfg.blocks.len();
    let mut at = vec![S::Unreached; n];
    if n == 0 {
        return Vec::new();
    }
    at[0] = S::Unknown;
    loop {
        let mut changed = false;
        for b in 0..n {
            let mut cur = match at[b] {
                S::Unreached => continue,
                S::Known(z) => Some(z),
                S::Unknown => None,
            };
            let blk = &cfg.blocks[b];
            for d in &decs[blk.first..blk.first + blk.count] {
                cur = type_after(d, cur);
            }
            let out = match cur {
                Some(z) => S::Known(z),
                None => S::Unknown,
            };
            let succs: Vec<usize> = match &blk.kind {
                End::Fall(t) | End::Jump(t) => vec![*t],
                End::Cond(t, f) => vec![*t, *f],
                End::Switch(ts) => ts.clone(),
                _ => Vec::new(),
            };
            for s in succs {
                let merged = match at[s] {
                    S::Unreached => out,
                    cur if cur == out => cur,
                    _ => S::Unknown,
                };
                if merged != at[s] {
                    at[s] = merged;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    at.iter()
        .map(|s| match s {
            S::Known(z) => Some(*z),
            _ => None,
        })
        .collect()
}

/// What a function's vector instructions say about how to model them.
#[derive(Default)]
pub(crate) struct Scan {
    /// Registers named as operands, one bit each.
    regs: u32,
    /// Register group sizes (LMUL) set somewhere: bits 0 to 3 for 1, 2, 4, 8.
    groups: u8,
    /// Some instruction widens or narrows: one of its operands is a group twice the
    /// size set.
    doubles: bool,
    /// Some setting keeps tail or masked-off elements of the destination.
    pub keep: bool,
}

impl Scan {
    pub fn add(&mut self, i: &RvInsn) {
        let Some(v) = rvv::decode(i.raw) else { return };
        for a in v.dst.iter().chain(v.args.iter()) {
            match a {
                VArg::V(n) => self.regs |= 1 << n,
                VArg::Mask => self.regs |= 1,
                VArg::VType(z) => {
                    self.keep |= rvv::vtype_keeps(*z);
                    if let 0..=3 = z & 7 {
                        self.groups |= 1 << (z & 7);
                    }
                }
                _ => {}
            }
        }
        if v.name == "vsetvl" {
            // The type comes from a register: anything.
            self.keep = true;
            self.groups |= 0b1111;
        }
        self.doubles |= ["vw", "vfw", "vn", "vfn"].iter().any(|p| v.name.starts_with(p));
    }

    /// Two registers named in the function that one register group would cover:
    /// writing the group changes the other register, which is not modelled.
    pub fn overlap(&self) -> Option<(u32, u32)> {
        let groups = if self.doubles {
            self.groups | (self.groups << 1)
        } else {
            self.groups
        };
        for g in 1..=3u32 {
            if groups & (1 << g) == 0 {
                continue;
            }
            let size = 1u32 << g;
            for a in (0..32).step_by(size as usize) {
                if self.regs & (1 << a) == 0 {
                    continue;
                }
                for b in a + 1..a + size {
                    if self.regs & (1 << b) != 0 {
                        return Some((a, b));
                    }
                }
            }
        }
        None
    }
}

fn type_name(z: u16) -> String {
    match rvv::vtype_text(z) {
        Some(t) => t.replace(", ", "_"),
        None => format!("{z:#x}"),
    }
}

pub(crate) fn lift_vector(l: &mut Lifter, i: &RvInsn) -> Option<Option<V>> {
    let v = rvv::decode(i.raw)?;
    let mut name = v.name.replace('.', "_");
    if v.kind == VKind::Config {
        let Some(VArg::X(rd)) = v.dst else { return None };
        // The application vector length: a register, everything (`-1`) when the
        // register is zero, or as it is when the destination is zero too.
        let avl = match v.args.first()? {
            VArg::X(0) if rd == 0 => None,
            VArg::X(0) => Some(l.c(Ty::I64, u64::MAX)),
            VArg::X(r) => Some(l.get(*r as u32)),
            VArg::Imm(n) => Some(l.c(Ty::I64, *n as u64)),
            _ => return None,
        };
        let vl = match (v.args.get(1)?, avl) {
            (VArg::VType(z), Some(n)) => l.intrin(&format!("{name}_{}", type_name(*z)), Ty::I64, &[n]),
            (VArg::VType(z), None) => {
                let old = l.get(LOC_VL);
                l.intrin(&format!("vtype_{}", type_name(*z)), Ty::I64, &[old])
            }
            (VArg::X(r), n) => {
                let ty = if *r == 0 {
                    l.c(Ty::I64, 0)
                } else {
                    l.get(*r as u32)
                };
                let n = match n {
                    Some(n) => n,
                    None => l.get(LOC_VL),
                };
                l.intrin(&name, Ty::I64, &[n, ty])
            }
            _ => return None,
        };
        l.set(LOC_VL, vl);
        if rd != 0 {
            l.set(rd as u32, vl);
        }
        l.rvv_type = match v.args.get(1) {
            Some(VArg::VType(z)) => Some(*z),
            _ => None,
        };
        return Some(None);
    }
    let mut args: Vec<V> = Vec::new();
    // Does the type setting keep part of the destination: the elements past `vl`
    // (tu), or those the mask leaves out (mu)? Where the setting is not known here,
    // go by whether any setting in the function does.
    let keeps = match l.rvv_type {
        Some(z) => z & 0x40 == 0 || (v.masked() && z & 0x80 == 0),
        None => l.rvv_keep,
    };
    // The destination as it was, where the instruction or the type setting keeps
    // part of it.
    let old = match v.dst {
        Some(VArg::V(n)) if v.reads_dst || (keeps && v.uses_vl) => Some(n),
        _ => None,
    };
    if let Some(n) = old {
        args.push(l.get(LOC_XREG + n as u32));
        if !v.reads_dst {
            name.push_str("_keep");
        }
    }
    for a in &v.args {
        args.push(match a {
            VArg::V(n) => l.get(LOC_XREG + *n as u32),
            VArg::X(0) => l.c(Ty::I64, 0),
            VArg::X(n) | VArg::Mem(n) => l.get(*n as u32),
            VArg::F(n) => l.get(LOC_FREG + *n as u32),
            VArg::Imm(k) => l.c(Ty::I64, *k as u64),
            VArg::Mask => l.get(LOC_XREG),
            VArg::VType(_) => return None,
        });
    }
    if v.masked() {
        name.push_str("_m");
    }
    if v.uses_vl {
        args.push(l.get(LOC_VL));
    }
    match (v.kind, v.dst) {
        (VKind::Store, _) => {
            l.intrin_se(&name, Ty::Void, &args);
        }
        (VKind::Load, Some(VArg::V(n))) => {
            // Reads memory: keeps its place among the stores.
            let r = l.intrin_se(&name, Ty::VScal, &args);
            l.set(LOC_XREG + n as u32, r);
            if v.sets_vl {
                // The load stops at the first element it cannot read.
                let vl = l.intrin("__vl_after", Ty::I64, &[r]);
                l.set(LOC_VL, vl);
            }
        }
        (_, Some(VArg::V(n))) => {
            let r = l.intrin(&name, Ty::VScal, &args);
            l.set(LOC_XREG + n as u32, r);
        }
        (_, Some(VArg::X(n))) => {
            let r = l.intrin(&name, Ty::I64, &args);
            if n != 0 {
                l.set(n as u32, r);
            }
        }
        (_, Some(VArg::F(n))) => {
            let r = l.intrin(&name, Ty::Vec, &args);
            l.set(LOC_FREG + n as u32, r);
        }
        _ => return None,
    }
    Some(None)
}
