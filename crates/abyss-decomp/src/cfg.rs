//! Basic-block discovery on the decoded instruction list.

use crate::dis::{Dec, Raw};
use crate::rv;
use crate::{Context, InsnKind};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum End {
    /// Falls into the next block.
    Fall(usize),
    Jump(usize),
    /// Taken block, fall-through block.
    Cond(usize, usize),
    /// Resolved jump table: block of each table entry, in table order.
    Switch(Vec<usize>),
    /// Direct jump to an address outside the function.
    TailCall(u64),
    /// Indirect jump that is not (yet) a resolved jump table.
    IndJump,
    Ret,
    Trap,
    /// Block ends in a call that does not return.
    NoRetCall,
    /// Control runs past the last byte of the function.
    FallOff,
    /// Direct branch into the middle of an instruction.
    BadTarget(u64),
}

#[derive(Debug, Clone)]
pub(crate) struct CfgBlock {
    /// Index of the first instruction in the decoded list; `count` may be 0 for
    /// synthetic stub blocks (conditional tail calls and the like).
    pub first: usize,
    pub count: usize,
    pub start: u64,
    pub end: u64,
    pub kind: End,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Cfg {
    pub blocks: Vec<CfgBlock>,
    pub warnings: Vec<String>,
}

const NORETURN: &[&str] = &[
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "__assert_fail",
    "__libc_assert_fail",
    "__assert",
    "__GI_abort",
    "__GI_exit",
    "__GI__exit",
    "__GI___assert_fail",
    "__GI___chk_fail",
    "__GI___fortify_fail",
    "__GI___libc_fatal",
    "__libc_siglongjmp",
    "__pthread_exit",
    "__pthread_unwind",
    "__pthread_unwind_next",
    "_dl_exception_free_and_fail",
    "__run_exit_handlers",
    "_dl_signal_cexception",
    "__libc_early_init_fail",
    "__cxa_call_unexpected",
    "__cxa_call_terminate",
    "__clang_call_terminate",
    "_ZSt17__throw_bad_allocv",
    "_ZSt20__throw_length_errorPKc",
    "_ZSt20__throw_out_of_rangePKc",
    "_ZSt24__throw_out_of_range_fmtPKcz",
    "_ZSt19__throw_logic_errorPKc",
    "_ZSt21__throw_runtime_errorPKc",
    "_ZSt16__throw_bad_castv",
    "_ZSt25__throw_bad_function_callv",
    "__ubsan_handle_missing_return",
    "__asan_report_error",
    "rust_begin_unwind",
    "panic",
    "__assert_fail_base",
    "__assert_perror_fail",
    "__stack_chk_fail",
    "__stack_chk_fail_local",
    "__fortify_fail",
    "__chk_fail",
    "__libc_fatal",
    "__libc_message",
    "__cxa_throw",
    "__cxa_rethrow",
    "__cxa_bad_cast",
    "__cxa_pure_virtual",
    "_Unwind_Resume",
    "longjmp",
    "siglongjmp",
    "__longjmp",
    "__libc_longjmp",
    "pthread_exit",
    "quick_exit",
    "err",
    "errx",
    "__libc_start_main",
    "__malloc_assert",
    "malloc_printerr",
    "_dl_fatal_printf",
    "_dl_signal_error",
    "_dl_signal_exception",
    "__libc_dynarray_at_failure",
    "std::terminate",
    "_ZSt9terminatev",
    "__ubsan_handle_builtin_unreachable",
];

pub(crate) fn is_noreturn_name(name: &str) -> bool {
    let n = name.strip_suffix("@plt").unwrap_or(name);
    NORETURN.contains(&n)
}

/// RISC-V `auipc r, hi` + `jalr rd, lo(r)` pairs are direct calls / jumps.
pub(crate) fn resolve_rv_pairs(decs: &mut [Dec]) {
    for i in 1..decs.len() {
        let (a, b) = decs.split_at_mut(i);
        let prev = &a[i - 1];
        let cur = &mut b[0];
        if let (Raw::Rv(p), Raw::Rv(c)) = (&prev.raw, &cur.raw) {
            if p.op == rv::Op::Auipc && c.op == rv::Op::Jalr && p.rd == c.rs1 && p.rd != 0 {
                let t = prev
                    .addr
                    .wrapping_add(p.imm as u64)
                    .wrapping_add(c.imm as u64);
                cur.target = Some(t);
                cur.kind = if c.rd != 0 {
                    InsnKind::Call
                } else {
                    InsnKind::Jump
                };
            }
        }
    }
}

pub(crate) fn build_cfg(
    decs: &[Dec],
    fstart: u64,
    fend: u64,
    tables: &HashMap<u64, Vec<u64>>,
    ctx: &dyn Context,
) -> Cfg {
    let mut cfg = Cfg::default();
    let n = decs.len();
    if n == 0 {
        return cfg;
    }
    let mut idx_of: HashMap<u64, usize> = HashMap::with_capacity(n);
    for (i, d) in decs.iter().enumerate() {
        idx_of.insert(d.addr, i);
    }
    let in_range = |t: u64| t >= fstart && t < fend;
    let mut leader = vec![false; n + 1];
    let mut noret = vec![false; n];
    leader[0] = true;
    for (i, d) in decs.iter().enumerate() {
        match d.kind {
            InsnKind::Jump | InsnKind::CondJump => {
                if let Some(t) = d.target {
                    if in_range(t) {
                        if let Some(&ti) = idx_of.get(&t) {
                            leader[ti] = true;
                        }
                    }
                }
                leader[i + 1] = true;
            }
            InsnKind::Call => {
                if let Some(t) = d.target {
                    // By name for what is only imported, by its code for what is here.
                    let named = ctx.symbol_at(t).is_some_and(|name| is_noreturn_name(&name));
                    if named || ctx.returns_at(t) == Some(false) {
                        noret[i] = true;
                        leader[i + 1] = true;
                    }
                }
            }
            InsnKind::Ret | InsnKind::Trap | InsnKind::IndirectJump | InsnKind::Invalid => {
                leader[i + 1] = true;
            }
            _ => {}
        }
        if let Some(ts) = tables.get(&d.addr) {
            for t in ts {
                if let Some(&ti) = idx_of.get(t) {
                    leader[ti] = true;
                }
            }
        }
    }
    // Raw blocks.
    let mut starts: Vec<usize> = (0..n).filter(|&i| leader[i]).collect();
    starts.push(n);
    let mut block_of = vec![usize::MAX; n];
    let mut raw: Vec<CfgBlock> = Vec::with_capacity(starts.len());
    for w in starts.windows(2) {
        let (s, e) = (w[0], w[1]);
        for slot in block_of.iter_mut().take(e).skip(s) {
            *slot = raw.len();
        }
        raw.push(CfgBlock {
            first: s,
            count: e - s,
            start: decs[s].addr,
            end: decs[e - 1].end(),
            kind: End::Trap,
        });
    }
    let nreal = raw.len();
    // Resolve a branch destination to a block, creating a stub when it leaves the
    // function or lands inside an instruction.
    let mut stubs: Vec<CfgBlock> = Vec::new();
    // Stubs carry the address of the branch they hang off, so everything emitted for
    // them maps back to an instruction of this function.
    let dest = |t: u64, from: u64, stubs: &mut Vec<CfgBlock>| -> usize {
        if in_range(t) {
            if let Some(&ti) = idx_of.get(&t) {
                return block_of[ti];
            }
            stubs.push(CfgBlock {
                first: 0,
                count: 0,
                start: from,
                end: from,
                kind: End::BadTarget(t),
            });
        } else {
            stubs.push(CfgBlock {
                first: 0,
                count: 0,
                start: from,
                end: from,
                kind: End::TailCall(t),
            });
        }
        nreal + stubs.len() - 1
    };
    for bi in 0..nreal {
        let last = raw[bi].first + raw[bi].count - 1;
        let d = &decs[last];
        let next = if last + 1 < n {
            Some(block_of[last + 1])
        } else {
            None
        };
        let fall = |stubs: &mut Vec<CfgBlock>| -> usize {
            match next {
                Some(b) => b,
                None => {
                    stubs.push(CfgBlock {
                        first: 0,
                        count: 0,
                        start: d.addr,
                        end: d.addr,
                        kind: End::FallOff,
                    });
                    nreal + stubs.len() - 1
                }
            }
        };
        let kind = match d.kind {
            InsnKind::Jump => match d.target {
                Some(t) if in_range(t) => match idx_of.get(&t) {
                    Some(&ti) => End::Jump(block_of[ti]),
                    None => End::BadTarget(t),
                },
                Some(t) => End::TailCall(t),
                None => End::IndJump,
            },
            InsnKind::CondJump => match d.target {
                Some(t) => {
                    let tk = dest(t, d.addr, &mut stubs);
                    let fl = fall(&mut stubs);
                    End::Cond(tk, fl)
                }
                None => End::Fall(fall(&mut stubs)),
            },
            InsnKind::Ret => End::Ret,
            InsnKind::Trap | InsnKind::Invalid => End::Trap,
            InsnKind::IndirectJump => match tables.get(&d.addr) {
                Some(ts) if !ts.is_empty() && ts.iter().all(|t| idx_of.contains_key(t)) => {
                    End::Switch(ts.iter().map(|t| block_of[idx_of[t]]).collect())
                }
                _ => End::IndJump,
            },
            InsnKind::Call if noret[last] => End::NoRetCall,
            _ => match next {
                Some(b) => End::Fall(b),
                None => End::FallOff,
            },
        };
        raw[bi].kind = kind;
    }
    raw.extend(stubs);
    // Keep only what is reachable from the entry, in address order (stubs last).
    let total = raw.len();
    let mut seen = vec![false; total];
    let mut stack = vec![0usize];
    seen[0] = true;
    while let Some(b) = stack.pop() {
        let mut push = |t: usize, stack: &mut Vec<usize>| {
            if t < total && !seen[t] {
                seen[t] = true;
                stack.push(t);
            }
        };
        match &raw[b].kind {
            End::Fall(t) | End::Jump(t) => push(*t, &mut stack),
            End::Cond(t, f) => {
                push(*t, &mut stack);
                push(*f, &mut stack);
            }
            End::Switch(ts) => {
                for t in ts {
                    push(*t, &mut stack);
                }
            }
            _ => {}
        }
    }
    let mut remap = vec![usize::MAX; total];
    let mut k = 0;
    for i in 0..total {
        if seen[i] {
            remap[i] = k;
            k += 1;
        }
    }
    for (i, mut b) in raw.into_iter().enumerate() {
        if !seen[i] {
            continue;
        }
        match &mut b.kind {
            End::Fall(t) | End::Jump(t) => *t = remap[*t],
            End::Cond(t, f) => {
                *t = remap[*t];
                *f = remap[*f];
            }
            End::Switch(ts) => {
                for t in ts.iter_mut() {
                    *t = remap[*t];
                }
            }
            _ => {}
        }
        cfg.blocks.push(b);
    }
    cfg
}
