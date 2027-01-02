//! Entry points behind the public API in `lib.rs`.

use crate::cfg::End;
use crate::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Number of panics the public entry points have caught (for tests).
pub(crate) static PANICS: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn disassemble(arch: Arch, code: &[u8], addr: u64) -> Vec<Insn> {
    crate::dis::disassemble(arch, code, addr)
}

/// Disassembly listing used when decompilation is not attempted or failed.
fn listing(arch: Arch, code: &[u8], addr: u64, warning: String) -> Decompiled {
    let insns = crate::dis::disassemble(arch, code, addr);
    let mut text = String::new();
    let mut lines = Vec::with_capacity(insns.len());
    for (k, i) in insns.iter().enumerate() {
        if k > 0 {
            text.push('\n');
        }
        text.push_str(&format!("    {:#x}: {}", i.addr, i.text));
        lines.push(LineMap {
            line: k as u32,
            addrs: vec![i.addr],
        });
    }
    Decompiled {
        text,
        lines,
        warnings: vec![warning],
        stats: Stats {
            insns: insns.len(),
            blocks: 0,
            gotos: 0,
            unlifted: insns.len(),
        },
    }
}

/// Naming hints per SSA value: debug variable index, piece of a debug aggregate
/// (`HINT_SUB + k`) or promoted stack slot (`HINT_SLOT + slot`).
fn build_hints(
    a: &crate::pipeline::Analysis,
    func_addr: u64,
) -> (Vec<u32>, Vec<crate::print::SubObj>) {
    use crate::ir::*;
    use crate::lift::{HINT_AFTER, HINT_BLOCK};
    use crate::outssa::NO_HINT;
    use crate::print::{SubObj, HINT_SLOT, HINT_SUB};
    let f = &a.f;
    let mut hint = vec![NO_HINT; f.insts.len()];
    let mut subs: Vec<SubObj> = Vec::new();
    let next: std::collections::HashMap<u64, u64> =
        a.decs.iter().map(|d| (d.addr, d.end())).collect();
    // Source variables of the same name and type in different scopes (`i` of two
    // loops) share one hint, so they can share one output variable.
    let canon = |var: usize| -> usize {
        match a.dbg.as_ref() {
            Some(d) => {
                let v = &d.vars[var];
                if v.param.is_some() {
                    return var;
                }
                d.vars
                    .iter()
                    .position(|o| o.param.is_none() && o.name == v.name && o.ty == v.ty)
                    .unwrap_or(var)
            }
            None => var,
        }
    };
    for &(v, loc, addr, kind) in &f.hints {
        let v = f.res_ro(v);
        if matches!(
            f.op(v),
            Op::Const(_) | Op::Addr(_) | Op::StackAddr(_) | Op::Undef | Op::Nop
        ) {
            continue;
        }
        let at = match kind {
            HINT_AFTER => next.get(&addr).copied().unwrap_or(addr.wrapping_add(1)),
            HINT_BLOCK => addr,
            _ => func_addr,
        };
        let cur = hint[v as usize];
        let has_dbg = cur != NO_HINT && cur < HINT_SLOT;
        if loc < LOC_SLOT {
            if has_dbg {
                continue;
            }
            if let Some(var) = a.dbg.as_ref().and_then(|d| d.reg_var_at(loc, at)) {
                hint[v as usize] = canon(var) as u32;
            }
        } else if let Some(slot) = f.slot_of(loc) {
            if has_dbg {
                continue;
            }
            let hit = a
                .dbg
                .as_ref()
                .and_then(|d| d.stack_var_at(slot.off, Some(at)).map(|x| (d, x)));
            match hit {
                Some((d, (var, delta))) => {
                    // A `long double` takes sixteen bytes, ten of which are the value.
                    let size = if slot.ty == Ty::F80 { 16 } else { slot.size as u64 };
                    let whole = d
                        .stack
                        .iter()
                        .any(|s| s.var == var && s.off == slot.off && s.size == size);
                    if delta == 0 && whole {
                        hint[v as usize] = canon(var) as u32;
                    } else {
                        let k = match subs.iter().position(|s| {
                            s.var == var && s.delta == delta && s.size == slot.size as u64
                        }) {
                            Some(k) => k,
                            None => {
                                subs.push(SubObj {
                                    var,
                                    delta,
                                    size: slot.size as u64,
                                });
                                subs.len() - 1
                            }
                        };
                        hint[v as usize] = HINT_SUB + k as u32;
                    }
                }
                None => {
                    if cur == NO_HINT {
                        hint[v as usize] = HINT_SLOT + (loc - LOC_SLOT);
                    }
                }
            }
        }
    }
    (hint, subs)
}

/// Everything up to (not including) printing: the structured statement tree and the
/// variable table it refers to.
pub(crate) struct Built {
    pub f: crate::ir::Func,
    pub low: crate::outssa::Lowered,
    pub body: Vec<crate::ast::Node>,
    pub label_addrs: Vec<u64>,
    pub decs: Vec<crate::dis::Dec>,
    pub cfg: crate::cfg::Cfg,
    pub warnings: Vec<String>,
    pub unlifted: usize,
    pub depth_limited: bool,
    pub ret: crate::calls::RetInfo,
    pub dbg: Option<crate::dbg::DbgVars>,
    pub subs: Vec<crate::print::SubObj>,
}

pub(crate) fn build(
    arch: Arch,
    code: &[u8],
    addr: u64,
    info: Option<&FunctionInfo>,
    types: &TypeTable,
    ctx: &dyn Context,
) -> Built {
    let a = crate::pipeline::analyze(arch, code, addr, info, types, ctx, false);
    let (mut hint, subs) = build_hints(&a, addr);
    let crate::pipeline::Analysis {
        mut f,
        decs,
        cfg,
        warnings,
        unlifted,
        ret,
        switches,
        dbg,
    } = a;
    let low = crate::outssa::lower(&mut f, &mut hint);
    let crate::outssa::Lowered {
        blocks,
        var_of,
        var_members,
        var_ty,
        var_hint,
        coalescing_skipped,
    } = low;
    let label_addrs: Vec<u64> = blocks.iter().map(|b| b.start).collect();
    let st = crate::structure::structure(blocks, &switches);
    let body = crate::cleanup::cleanup(st.body, ret.ty.is_none());
    let low = crate::outssa::Lowered {
        blocks: Vec::new(),
        var_of,
        var_members,
        var_ty,
        var_hint,
        coalescing_skipped,
    };
    Built {
        f,
        low,
        body,
        label_addrs,
        decs,
        cfg,
        warnings,
        unlifted,
        depth_limited: st.depth_limited,
        ret,
        dbg,
        subs,
    }
}

fn decompile_inner(
    arch: Arch,
    code: &[u8],
    addr: u64,
    info: Option<&FunctionInfo>,
    types: &TypeTable,
    ctx: &dyn Context,
    opts: &Options,
) -> Decompiled {
    // Cheap upper bound first so huge inputs never reach the analysis.
    let min_len = match arch {
        Arch::X86_64 => 1,
        Arch::Riscv64 => 2,
    };
    if code.len() / min_len > opts.max_insns.saturating_mul(15) {
        return listing(
            arch,
            code,
            addr,
            format!(
                "function is larger than max_insns ({}); not decompiled",
                opts.max_insns
            ),
        );
    }
    let ninsns = crate::dis::decode_all(arch, code, addr).len();
    if ninsns > opts.max_insns {
        return listing(
            arch,
            code,
            addr,
            format!(
                "function has {ninsns} instructions (max_insns is {}); not decompiled",
                opts.max_insns
            ),
        );
    }
    if ninsns == 0 {
        let name = info
            .map(|i| i.name.clone())
            .or_else(|| ctx.symbol_at(addr))
            .unwrap_or_else(|| format!("sub_{addr:x}"));
        return Decompiled {
            text: format!("void {name}(void)\n{{\n}}"),
            lines: Vec::new(),
            warnings: vec!["empty function body".to_string()],
            stats: Stats::default(),
        };
    }
    let b = build(arch, code, addr, info, types, ctx);
    let printed = crate::print::print(&crate::print::PrintInput {
        arch,
        f: &b.f,
        low: &b.low,
        body: &b.body,
        info,
        types,
        ctx,
        opts,
        dbg: b.dbg.as_ref(),
        subs: &b.subs,
        ret: b.ret,
        func_addr: addr,
        label_addrs: &b.label_addrs,
    });
    let Built {
        decs,
        cfg,
        mut warnings,
        unlifted,
        depth_limited,
        low,
        ..
    } = b;
    let coalescing_skipped = low.coalescing_skipped;
    if unlifted > 0 {
        warnings.push(format!(
            "{unlifted} instruction(s) have no semantics here and are shown as __asm(...)"
        ));
    }
    if printed.gotos > 0 {
        warnings.push(format!(
            "{} goto(s) remain: control flow is not fully structured",
            printed.gotos
        ));
    }
    if coalescing_skipped {
        warnings.push(
            "function too large for variable coalescing: more temporaries than necessary"
                .to_string(),
        );
    }
    if depth_limited {
        warnings.push(
            "nesting too deep: part of the function is emitted as labelled sections".to_string(),
        );
    }
    warnings.extend(printed.warnings);
    warnings.dedup();
    let stats = Stats {
        insns: decs.len(),
        blocks: cfg.blocks.iter().filter(|b| b.count > 0).count(),
        gotos: printed.gotos,
        unlifted,
    };
    Decompiled {
        text: printed.text,
        lines: printed.lines,
        warnings,
        stats,
    }
}

pub(crate) fn decompile(
    arch: Arch,
    code: &[u8],
    addr: u64,
    info: Option<&FunctionInfo>,
    types: &TypeTable,
    ctx: &dyn Context,
    opts: &Options,
) -> Decompiled {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decompile_inner(arch, code, addr, info, types, ctx, opts)
    }));
    match r {
        Ok(d) => d,
        Err(_) => {
            PANICS.fetch_add(1, Ordering::Relaxed);
            listing(
                arch,
                code,
                addr,
                "internal error while decompiling; showing the disassembly instead".to_string(),
            )
        }
    }
}

pub(crate) fn debug_ir(
    arch: Arch,
    code: &[u8],
    addr: u64,
    info: Option<&FunctionInfo>,
    types: &TypeTable,
    ctx: &dyn Context,
) -> String {
    let a = crate::pipeline::analyze(arch, code, addr, info, types, ctx, false);
    let mut s = crate::ir::dump(&a.f);
    for w in &a.warnings {
        s.push_str(&format!("warning: {w}\n"));
    }
    s
}

fn control_flow_inner(arch: Arch, code: &[u8], addr: u64, ctx: &dyn Context) -> Vec<Block> {
    let a = crate::pipeline::analyze(arch, code, addr, None, &TypeTable::default(), ctx, true);
    let blocks = &a.cfg.blocks;
    let mut out = Vec::new();
    for b in blocks {
        if b.count == 0 {
            continue;
        }
        let real = |t: usize| blocks.get(t).filter(|x| x.count > 0).map(|x| x.start);
        let stub_exits = |t: usize| blocks.get(t).map(|x| x.count == 0).unwrap_or(false);
        let mut succs = Vec::new();
        let mut exits = false;
        match &b.kind {
            End::Fall(t) | End::Jump(t) => match real(*t) {
                Some(s) => succs.push(s),
                None => exits = true,
            },
            End::Cond(t, f) => {
                for x in [*t, *f] {
                    match real(x) {
                        Some(s) => {
                            if !succs.contains(&s) {
                                succs.push(s)
                            }
                        }
                        None => exits |= stub_exits(x),
                    }
                }
            }
            End::Switch(ts) => {
                for t in ts {
                    if let Some(s) = real(*t) {
                        if !succs.contains(&s) {
                            succs.push(s);
                        }
                    }
                }
            }
            End::TailCall(_)
            | End::IndJump
            | End::Ret
            | End::Trap
            | End::NoRetCall
            | End::FallOff
            | End::BadTarget(_) => exits = true,
        }
        out.push(Block {
            start: b.start,
            end: b.end,
            succs,
            exits,
        });
    }
    out.sort_by_key(|b| b.start);
    out
}

pub(crate) fn control_flow(arch: Arch, code: &[u8], addr: u64, ctx: &dyn Context) -> Vec<Block> {
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        control_flow_inner(arch, code, addr, ctx)
    }));
    match r {
        Ok(b) => b,
        Err(_) => {
            PANICS.fetch_add(1, Ordering::Relaxed);
            Vec::new()
        }
    }
}
