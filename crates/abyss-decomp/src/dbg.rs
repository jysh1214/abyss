//! Debug-information view used for naming: which source variable lives in which
//! register or stack offset at which address.

use crate::ir::*;
use crate::lift::{abi, dwarf_reg_loc};
use crate::types::*;
use crate::Arch;

#[derive(Debug, Clone)]
pub(crate) struct VarRef {
    pub name: String,
    pub ty: Option<TypeId>,
    /// Index into `FunctionInfo::params` for parameters.
    pub param: Option<usize>,
}

#[derive(Debug, Clone)]
pub(crate) struct RegVar {
    pub loc: u32,
    pub range: Option<(u64, u64)>,
    pub var: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct StackVar {
    /// Offset from the entry stack pointer.
    pub off: i64,
    /// RISC-V: how many lengths of a vector register on top of the offset, for a
    /// variable in or below the part of a frame that holds vectors. Zero elsewhere.
    pub vk: i64,
    pub size: u64,
    /// The vector registers a variable of a RISC-V vector type takes (its size is a
    /// multiple of their length, and `size` says nothing); zero for any other.
    pub regs: u8,
    pub range: Option<(u64, u64)>,
    pub var: usize,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DbgVars {
    pub vars: Vec<VarRef>,
    pub regs: Vec<RegVar>,
    pub stack: Vec<StackVar>,
    pub globals: Vec<(u64, usize)>,
}

fn in_range(r: Option<(u64, u64)>, addr: u64) -> bool {
    match r {
        None => true,
        Some((lo, hi)) => addr >= lo && addr < hi,
    }
}

impl DbgVars {
    pub fn build(info: &FunctionInfo, types: &TypeTable, arch: Arch, f: &Func) -> DbgVars {
        let abi = abi(arch);
        let mut d = DbgVars::default();
        // Where in the frame a register points for most of the body: the offset from
        // the entry stack pointer and (RISC-V, a frame with vectors in it) how many
        // lengths of a vector register on top.
        let reg_place = |loc: u32| -> Option<(i64, i64)> {
            // (lengths, offset): in that order the lowest place comes first.
            let mut at: Vec<(i64, i64)> = Vec::new();
            for h in &f.hints {
                if h.1 != loc {
                    continue;
                }
                match f.op(f.res_ro(h.0)) {
                    Op::StackAddr(o) => at.push((0, o)),
                    Op::VStackAddr(o, k) => at.push((k as i64, o as i64)),
                    _ => {}
                }
            }
            if at.is_empty() {
                return None;
            }
            at.sort_unstable();
            if loc == abi.sp {
                return Some((at[0].1, at[0].0));
            }
            let mut best = (at[0], 0usize);
            let mut i = 0;
            while i < at.len() {
                let mut j = i;
                while j < at.len() && at[j] == at[i] {
                    j += 1;
                }
                if j - i > best.1 {
                    best = (at[i], j - i);
                }
                i = j;
            }
            Some((best.0 .1, best.0 .0))
        };
        let fb = match info.frame_base {
            FrameBase::Reg(r) => dwarf_reg_loc(arch, r).and_then(&reg_place),
            FrameBase::Cfa => Some((abi.cfa_off, 0)),
            FrameBase::Unknown => None,
        };
        let all = info
            .params
            .iter()
            .enumerate()
            .map(|(i, v)| (v, Some(i)))
            .chain(info.locals.iter().map(|v| (v, None)));
        for (v, param) in all {
            let idx = d.vars.len();
            d.vars.push(VarRef {
                name: v.name.clone(),
                ty: v.ty,
                param,
            });
            let size = v.ty.and_then(|t| types.size_of(t, 8)).unwrap_or(1).max(1);
            let regs = match (arch, v.ty) {
                (Arch::Riscv64, Some(t)) => crate::rvvty::rvv_type(types, t).map(|t| t.registers()).unwrap_or(0),
                _ => 0,
            };
            for l in &v.locs {
                // The place as (offset, lengths of a vector register).
                let place = match l.place {
                    Place::Reg(r) => {
                        if let Some(loc) = dwarf_reg_loc(arch, r) {
                            d.regs.push(RegVar {
                                loc,
                                range: l.range,
                                var: idx,
                            });
                        }
                        None
                    }
                    Place::FrameOffset(o) => fb.map(|b| (b.0.wrapping_add(o), b.1)),
                    Place::RegOffset(r, o) => {
                        dwarf_reg_loc(arch, r).and_then(&reg_place).map(|b| (b.0.wrapping_add(o), b.1))
                    }
                    Place::CfaOffset(o) => Some((abi.cfa_off.wrapping_add(o), 0)),
                    Place::FrameOffsetScaled(o, vk) => fb.map(|b| (b.0.wrapping_add(o), b.1.wrapping_add(vk))),
                    Place::Addr(a) => {
                        d.globals.push((a, idx));
                        None
                    }
                    Place::Unknown => None,
                };
                if let Some((off, vk)) = place {
                    d.stack.push(StackVar {
                        off,
                        vk,
                        size: if regs > 0 { 1 } else { size },
                        regs,
                        range: l.range,
                        var: idx,
                    });
                }
            }
        }
        d
    }

    pub fn reg_var_at(&self, loc: u32, addr: u64) -> Option<usize> {
        self.regs
            .iter()
            .find(|r| r.loc == loc && in_range(r.range, addr))
            .map(|r| r.var)
    }

    /// Variable covering a place in the frame, and the offset inside it: `off` from
    /// the entry stack pointer and `vk` lengths of a vector register on top.
    pub fn place_var_at(&self, off: i64, vk: i64, addr: Option<u64>) -> Option<(usize, u64)> {
        let hit = |s: &&StackVar| s.vk == vk && off >= s.off && off < s.off.wrapping_add(s.size as i64);
        let exact = self.stack.iter().filter(hit).find(|s| match addr {
            Some(a) => in_range(s.range, a),
            None => true,
        });
        exact
            .or_else(|| self.stack.iter().find(hit))
            .map(|s| (s.var, (off - s.off) as u64))
    }

    /// The variable takes up exactly what is at that place: `size` bytes, or for a
    /// vector its registers.
    pub fn is_whole(&self, var: usize, off: i64, vk: i64, size: u64, vector: bool) -> bool {
        self.stack.iter().any(|s| {
            s.var == var
                && s.off == off
                && s.vk == vk
                && if vector { s.regs > 0 } else { s.regs == 0 && s.size == size }
        })
    }

    /// Known objects at fixed offsets, as `[lo, hi)`.
    pub fn extents(&self) -> Vec<(i64, i64)> {
        self.stack
            .iter()
            .filter(|s| s.vk == 0)
            .map(|s| (s.off, s.off.wrapping_add(s.size as i64)))
            .collect()
    }

    /// Known objects in or below the part of a RISC-V frame that holds vectors:
    /// (offset, lengths of a vector register on top, bytes, vector registers).
    pub fn scaled_extents(&self) -> Vec<(i64, i64, i64, i64)> {
        self.stack
            .iter()
            .filter(|s| s.vk != 0)
            .map(|s| (s.off, s.vk, if s.regs > 0 { 0 } else { s.size as i64 }, s.regs as i64))
            .collect()
    }
}
