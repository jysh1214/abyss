//! Analysis driver: decode → CFG → lift → SSA → simplify → stack promotion, repeated
//! while jump tables keep being resolved.

use crate::calls::{self, RetInfo};
use crate::cfg::{self, Cfg};
use crate::dbg::DbgVars;
use crate::dis::{self, Dec};
use crate::ir::*;
use crate::lift::{self, abi, Capture, LiftInput, HINT_AFTER};
use crate::opt::{self, linear};
use crate::types::*;
use crate::{Arch, Context, InsnKind};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub(crate) struct SwitchInfo {
    pub targets: Vec<u64>,
    pub capture: Capture,
    /// Address of the conditional branch that bounds the index, and whether its taken
    /// side is the out-of-range (default) side.
    pub bound: Option<(u64, bool)>,
    /// The table length was not proven by a bounds check.
    pub guessed: bool,
}

pub(crate) struct Analysis {
    pub f: Func,
    pub decs: Vec<Dec>,
    pub cfg: Cfg,
    pub warnings: Vec<String>,
    pub unlifted: usize,
    pub ret: RetInfo,
    pub switches: HashMap<u64, SwitchInfo>,
    pub dbg: Option<DbgVars>,
}

fn strip_ext(f: &Func, mut v: V) -> V {
    for _ in 0..4 {
        match f.op(v) {
            Op::Zext | Op::Sext | Op::Trunc => v = f.arg(v, 0),
            _ => break,
        }
    }
    v
}

struct TableShape {
    table: u64,
    size: u64,
    base: Option<u64>,
    idx: V,
}

/// Recognise `load(table + idx*size)` (optionally `+ base`) as a jump-table dispatch.
fn table_shape(f: &Func, t: V) -> Option<TableShape> {
    let (load, base) = match f.op(t) {
        Op::Load => (t, None),
        Op::Sext | Op::Zext if f.op(f.arg(t, 0)) == Op::Load => (f.arg(t, 0), None),
        Op::Add => {
            let (x, y) = (f.arg(t, 0), f.arg(t, 1));
            let (x, c) = match (f.cst(x), f.cst(y)) {
                (None, Some(c)) => (x, c),
                (Some(c), None) => (y, c),
                _ => return None,
            };
            let l = match f.op(x) {
                Op::Load => x,
                Op::Sext | Op::Zext if f.op(f.arg(x, 0)) == Op::Load => f.arg(x, 0),
                _ => return None,
            };
            (l, Some(c))
        }
        _ => return None,
    };
    let size = f.ty(load).bytes();
    if size != 4 && size != 8 {
        return None;
    }
    let lin = linear(f, f.arg(load, 0));
    if lin.stack.is_some() || lin.terms.len() != 1 || lin.terms[0].1 != size as i64 {
        return None;
    }
    Some(TableShape {
        table: lin.c as u64,
        size,
        base,
        idx: lin.terms[0].0,
    })
}

/// Bound on the table index from a dominating conditional branch.
fn find_bound(f: &Func, block: B, idx: V) -> Option<(u64, u64, bool)> {
    let core = strip_ext(f, idx);
    let mut b = block;
    for _ in 0..8 {
        let preds = &f.blocks[b as usize].preds;
        if preds.len() != 1 {
            return None;
        }
        let p = preds[0];
        if let Term::Cond(c, t, fl) = f.blocks[p as usize].term {
            if t != fl && f.args(c).len() == 2 {
                let taken = t == b;
                let (x, y) = (f.arg(c, 0), f.arg(c, 1));
                let n = match (f.op(c), f.cst(x), f.cst(y)) {
                    // K <u x : out of range when taken
                    (Op::Ult, Some(k), None) if !taken && strip_ext(f, y) == core => {
                        Some(k.wrapping_add(1))
                    }
                    (Op::Ule, Some(k), None) if !taken && strip_ext(f, y) == core => Some(k),
                    (Op::Ult, None, Some(k)) if taken && strip_ext(f, x) == core => Some(k),
                    (Op::Ule, None, Some(k)) if taken && strip_ext(f, x) == core => {
                        Some(k.wrapping_add(1))
                    }
                    _ => None,
                };
                if let Some(n) = n {
                    if n > 0 && n <= 4096 {
                        return Some((n, f.blocks[p as usize].term_addr, !taken));
                    }
                }
            }
        }
        b = p;
    }
    None
}

pub(crate) fn analyze(
    arch: Arch,
    code: &[u8],
    addr: u64,
    info: Option<&FunctionInfo>,
    types: &TypeTable,
    ctx: &dyn Context,
    cfg_only: bool,
) -> Analysis {
    let mut decs = dis::decode_all(arch, code, addr);
    if arch == Arch::Riscv64 {
        cfg::resolve_rv_pairs(&mut decs);
    }
    let fend = addr.wrapping_add(code.len() as u64);
    let insn_at: HashMap<u64, usize> = decs.iter().enumerate().map(|(i, d)| (d.addr, i)).collect();
    let mut tables: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut switches: HashMap<u64, SwitchInfo> = HashMap::new();
    let mut failed: Vec<u64> = Vec::new();
    let has_indirect = decs.iter().any(|d| d.kind == InsnKind::IndirectJump);
    let max_iter = if has_indirect { 4 } else { 1 };
    let mut last: Option<Analysis> = None;
    for iter in 0..max_iter {
        let cfg = cfg::build_cfg(&decs, addr, fend, &tables, ctx);
        if cfg_only && !has_indirect {
            return Analysis {
                f: Func::default(),
                decs,
                cfg,
                warnings: Vec::new(),
                unlifted: 0,
                ret: RetInfo::default(),
                switches,
                dbg: None,
            };
        }
        let captures: Vec<Capture> = switches.values().map(|s| s.capture.clone()).collect();
        let lifted = lift::lift(&LiftInput {
            arch,
            code,
            base: addr,
            decs: &decs,
            cfg: &cfg,
            info,
            types,
            ctx,
            captures: &captures,
        });
        let mut f = lifted.f;
        let mut warnings = cfg.warnings.clone();
        warnings.extend(lifted.warnings);
        crate::ssa::compute_dom(&mut f);
        crate::ssa::construct(&mut f, addr);
        opt::widen_vectors(&mut f);
        // The entry stack pointer is the origin of all stack addresses.
        let sp_loc = abi(arch).sp;
        for i in 0..f.insts.len() {
            if f.insts[i].op == Op::Init(sp_loc) {
                f.insts[i].op = Op::StackAddr(0);
            }
        }
        opt::simplify(&mut f);
        if opt::split_cond_phis(&mut f) {
            opt::simplify(&mut f);
        }
        if arch == Arch::Riscv64 && (crate::lift_rvv::join_groups(&mut f) | crate::lift_rvv::join_fields(&mut f)) {
            opt::simplify(&mut f);
        }
        calls::prune_calls(&mut f, arch, types, ctx);
        calls::vector_results(&mut f, arch);
        let vcall = if arch == Arch::Riscv64 { ctx.vector_call_at(addr) } else { None };
        let ret = calls::analyze_rets(&mut f, arch, types, info, vcall);
        opt::dce(&mut f);
        calls::fix_float_returns(&mut f);
        opt::simplify(&mut f);
        let dbg = info.map(|i| DbgVars::build(i, types, arch, &f));
        let extents = dbg.as_ref().map(|d| d.extents()).unwrap_or_default();
        crate::stack::promote(&mut f, arch, &extents, addr);
        if arch == Arch::Riscv64 && f.strs.iter().any(|s| s == crate::lift_rv::VLENB) {
            // A frame with vectors in it: once the addresses kept in slots are values,
            // the vectors saved in the frame are too.
            opt::simplify(&mut f);
            opt::dce(&mut f);
            let extents = dbg.as_ref().map(|d| d.scaled_extents()).unwrap_or_default();
            crate::stack::promote_vectors(&mut f, &extents, addr);
        }
        let abi = abi(arch);
        let mut arg_locs: Vec<u32> = abi.int_args.to_vec();
        arg_locs.extend(abi.fp_args.iter().map(|r| LOC_FREG + r));
        for _ in 0..6 {
            opt::simplify(&mut f);
            if opt::split_cond_phis(&mut f) {
                opt::simplify(&mut f);
            }
            opt::dce(&mut f);
            let retyped = arch == Arch::Riscv64 && opt::retype_loads(&mut f);
            if !opt::narrow(&mut f, &arg_locs) && !retyped {
                break;
            }
        }
        opt::dce(&mut f);
        let mut ret = ret;
        if arch == Arch::Riscv64 {
            crate::lift_rv::drop_return_guards(&mut f);
            // Types of the vector values, while the operands are where the lifter
            // put them.
            let declared = info.and_then(|i| i.ret).and_then(|t| crate::rvvty::rvv_type(types, t));
            crate::rvvty::infer_types(&mut f, declared.filter(|_| ret.ty == Some(Ty::VScal)));
            if ret.ty == Some(Ty::VScal) {
                ret.vty = calls::returned_vector_type(&f);
            }
            let params = info.is_none() && vcall != Some(false);
            if crate::lift_rv::resolve_rounding(&mut f) | crate::lift_rvv::drop_undefined_keeps(&mut f, params) {
                opt::simplify(&mut f);
                opt::dce(&mut f);
            }
        }
        for _ in 0..3 {
            if !opt::late_compares(&mut f) {
                break;
            }
            opt::simplify(&mut f);
            opt::dce(&mut f);
        }

        // Indirect tail "calls" that are really jump-table dispatches.
        let mut new_tables = false;
        if has_indirect {
            let cands: Vec<(V, B)> = f
                .blocks
                .iter()
                .enumerate()
                .flat_map(|(bi, b)| b.insts.iter().map(move |&v| (v, bi as B)))
                .filter(|(v, _)| {
                    f.op(*v) == Op::Call
                        && f.calls
                            .get(v)
                            .map(|c| c.tail && c.target_addr.is_none())
                            .unwrap_or(false)
                })
                .collect();
            for (call, b) in cands {
                let jump_addr = f.blocks[b as usize].term_addr;
                let t = f.arg(call, 0);
                let Some(shape) = table_shape(&f, t) else {
                    continue;
                };
                if failed.contains(&jump_addr) || iter + 1 == max_iter {
                    // Shaped like a table but not resolvable: keep it as a computed goto.
                    to_indjump(&mut f, b, call, t);
                    warnings.push(format!(
                        "unresolved jump table at {jump_addr:#x}; emitted as computed goto"
                    ));
                    continue;
                }
                let bound = find_bound(&f, b, shape.idx);
                let n = bound.map(|x| x.0).unwrap_or(512);
                let mut targets: Vec<u64> = Vec::new();
                if let Some(data) = ctx
                    .read(shape.table, (n * shape.size) as usize)
                    .or_else(|| {
                        // Without a bound, shrink until the read succeeds.
                        (1..=9).rev().find_map(|sh| {
                            ctx.read(shape.table, ((1u64 << sh) * shape.size) as usize)
                        })
                    })
                {
                    for e in data.chunks_exact(shape.size as usize) {
                        let raw = if shape.size == 8 {
                            u64::from_le_bytes(e.try_into().unwrap_or([0; 8]))
                        } else {
                            let w = u32::from_le_bytes(e.try_into().unwrap_or([0; 4]));
                            match (shape.base, f.op(t)) {
                                (Some(_), _) | (None, Op::Sext) => w as i32 as i64 as u64,
                                _ => w as u64,
                            }
                        };
                        let tgt = match shape.base {
                            Some(bse) => bse.wrapping_add(raw),
                            None => raw,
                        };
                        if tgt < addr || tgt >= fend || !insn_at.contains_key(&tgt) {
                            break;
                        }
                        targets.push(tgt);
                    }
                }
                let complete = bound
                    .map(|x| targets.len() as u64 == x.0)
                    .unwrap_or(!targets.is_empty());
                // The index must be re-capturable on the next lift.
                let cap = f
                    .hints
                    .iter()
                    .filter(|h| h.1 < LOC_FREG && f.res_ro(h.0) == shape.idx)
                    .min_by_key(|h| (h.3 != HINT_AFTER, h.2))
                    .map(|h| Capture {
                        loc: h.1,
                        addr: h.2,
                        kind: h.3,
                        jump_addr,
                    });
                match (complete, cap) {
                    (true, Some(capture)) => {
                        tables.insert(jump_addr, targets.clone());
                        switches.insert(
                            jump_addr,
                            SwitchInfo {
                                targets,
                                capture,
                                bound: bound.map(|x| (x.1, x.2)),
                                guessed: bound.is_none(),
                            },
                        );
                        new_tables = true;
                    }
                    _ => {
                        failed.push(jump_addr);
                        to_indjump(&mut f, b, call, t);
                        warnings.push(format!(
                            "unresolved jump table at {jump_addr:#x}; emitted as computed goto"
                        ));
                    }
                }
            }
        }
        for s in switches.values() {
            if s.guessed && !new_tables {
                warnings.push(format!(
                    "jump table at {:#x}: no bounds check found, {} cases guessed from table contents",
                    s.capture.jump_addr,
                    s.targets.len()
                ));
            }
        }
        // Stack analysis honesty: a stack pointer that is not "entry sp + constant"
        // somewhere means slots below that point are not tracked. A RISC-V frame with
        // vectors in it adds a multiple of the length of a vector register to that,
        // which is as fixed.
        let fixed = |v: V| {
            matches!(f.op(v), Op::StackAddr(_)) || (arch == Arch::Riscv64 && opt::frame_address(&f, v).is_some())
        };
        let dyn_sp = f.hints.iter().any(|h| h.1 == sp_loc && !fixed(f.res_ro(h.0)));
        if dyn_sp {
            warnings.push(
                "the stack pointer changes by a computed amount (alloca or an unmodelled instruction): stack variables are not tracked precisely".to_string(),
            );
        }
        let a = Analysis {
            f,
            decs: decs.clone(),
            cfg,
            warnings,
            unlifted: lifted.unlifted,
            ret,
            switches: switches.clone(),
            dbg,
        };
        last = Some(a);
        if !new_tables {
            break;
        }
    }
    match last {
        Some(a) => a,
        None => Analysis {
            f: Func::default(),
            decs,
            cfg: Cfg::default(),
            warnings: Vec::new(),
            unlifted: 0,
            ret: RetInfo::default(),
            switches,
            dbg: None,
        },
    }
}

/// Turn the tail call that ends block `b` back into a computed jump.
fn to_indjump(f: &mut Func, b: B, call: V, target: V) {
    f.blocks[b as usize].insts.retain(|&v| v != call);
    f.calls.remove(&call);
    f.blocks[b as usize].term = Term::IndJump(target);
    opt::dce(f);
}
