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
    pub size: u64,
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
        // Entry-relative offset a register holds for most of the body.
        let reg_off = |loc: u32| -> Option<i64> {
            let mut offs: Vec<i64> = Vec::new();
            for h in &f.hints {
                if h.1 != loc {
                    continue;
                }
                let v = f.res_ro(h.0);
                if let Op::StackAddr(o) = f.op(v) {
                    offs.push(o);
                }
            }
            if offs.is_empty() {
                return None;
            }
            if loc == abi.sp {
                return offs.iter().copied().min();
            }
            offs.sort_unstable();
            let mut best = (offs[0], 0usize);
            let mut i = 0;
            while i < offs.len() {
                let mut j = i;
                while j < offs.len() && offs[j] == offs[i] {
                    j += 1;
                }
                if j - i > best.1 {
                    best = (offs[i], j - i);
                }
                i = j;
            }
            Some(best.0)
        };
        let fb = match info.frame_base {
            FrameBase::Reg(r) => dwarf_reg_loc(arch, r).and_then(&reg_off),
            FrameBase::Cfa => Some(abi.cfa_off),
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
            for l in &v.locs {
                match l.place {
                    Place::Reg(r) => {
                        if let Some(loc) = dwarf_reg_loc(arch, r) {
                            d.regs.push(RegVar {
                                loc,
                                range: l.range,
                                var: idx,
                            });
                        }
                    }
                    Place::FrameOffset(o) => {
                        if let Some(b) = fb {
                            d.stack.push(StackVar {
                                off: b.wrapping_add(o),
                                size,
                                range: l.range,
                                var: idx,
                            });
                        }
                    }
                    Place::RegOffset(r, o) => {
                        if let Some(b) = dwarf_reg_loc(arch, r).and_then(&reg_off) {
                            d.stack.push(StackVar {
                                off: b.wrapping_add(o),
                                size,
                                range: l.range,
                                var: idx,
                            });
                        }
                    }
                    Place::CfaOffset(o) => {
                        d.stack.push(StackVar {
                            off: abi.cfa_off.wrapping_add(o),
                            size,
                            range: l.range,
                            var: idx,
                        });
                    }
                    Place::Addr(a) => d.globals.push((a, idx)),
                    Place::Unknown => {}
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

    /// Variable covering stack offset `off` (and the offset inside it).
    pub fn stack_var_at(&self, off: i64, addr: Option<u64>) -> Option<(usize, u64)> {
        let hit = |s: &&StackVar| off >= s.off && off < s.off.wrapping_add(s.size as i64);
        let exact = self.stack.iter().filter(hit).find(|s| match addr {
            Some(a) => in_range(s.range, a),
            None => true,
        });
        exact
            .or_else(|| self.stack.iter().find(hit))
            .map(|s| (s.var, (off - s.off) as u64))
    }

    pub fn extents(&self) -> Vec<(i64, i64)> {
        self.stack
            .iter()
            .map(|s| (s.off, s.off.wrapping_add(s.size as i64)))
            .collect()
    }
}
