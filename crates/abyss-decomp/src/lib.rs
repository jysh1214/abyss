//! abyss-decomp: disassembler and debug-info-guided decompiler for x86-64 and RISC-V
//! (RV64GC with the extensions of the RVA23 profiles).
//!
//! This crate is a pure library. It never reads files and never touches the report
//! database: callers hand it the bytes of one function, whatever debug information they
//! have for it, and a [`Context`] for lookups into the rest of the program image.
//!
//! The public items in this file are the contract with the rest of abyss (CLI, TUI,
//! indexer). Additions are fine; changing or removing an existing item is not.
//!
//! Every public function must be total: malformed or truncated input yields a degraded
//! result (raw `.byte` lines, `goto`, a warning), never a panic and never an endless loop.

#[cfg(test)]
extern crate self as abyss_decomp;

mod api_impl;
mod ast;
mod calls;
mod cfg;
mod cleanup;
mod dbg;
mod dis;
mod half;
#[cfg(test)]
mod interp_tests;
mod ir;
mod known;
mod lift;
mod lift_rv;
mod lift_rvv;
mod lift_rvx;
mod lift_x86;
mod lift_x86_vec;
mod lift_x87;
mod opt;
mod outssa;
mod peek;
mod pipeline;
mod print;
pub mod rv;
pub mod rvv;
mod rvvty;
pub mod rvx;
mod ssa;
mod stack;
mod structure;
pub mod types;

pub use types::*;

/// Target architecture of the code being analysed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Arch {
    X86_64,
    /// RV64GC (IMAFDC + Zicsr + Zifencei) with what the RVA23 profiles add to it or
    /// leave optional (see [`rv`]), little endian.
    Riscv64,
}

/// Coarse classification of one instruction, enough to build a control-flow graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InsnKind {
    Other,
    /// Direct call; `target` is set.
    Call,
    /// Call through a register or memory operand.
    IndirectCall,
    /// Unconditional direct jump; `target` is set.
    Jump,
    /// Conditional direct branch; `target` is the taken destination.
    CondJump,
    /// Jump through a register or memory operand (jump table, tail call through pointer).
    IndirectJump,
    Ret,
    /// Traps and other instructions execution does not fall through (ud2, ebreak, hlt).
    Trap,
    /// Bytes that do not decode. `text` is a `.byte` directive.
    Invalid,
}

/// One decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insn {
    pub addr: u64,
    pub len: u8,
    /// Assembly text without the address, e.g. `mov rax, [rbp-8]` or `addi sp, sp, -32`.
    /// x86 uses Intel syntax. Direct branch and call targets are printed as hex
    /// addresses; callers add symbol names themselves.
    pub text: String,
    pub kind: InsnKind,
    /// Destination of a direct call, jump or conditional branch.
    pub target: Option<u64>,
}

/// Linear-sweep disassembly of `code`, whose first byte is at virtual address `addr`.
///
/// Decodes until the end of `code`. Undecodable bytes become [`InsnKind::Invalid`]
/// entries (one byte on x86, two or four bytes on RISC-V as the length bits say) so the
/// sum of `len` always equals `code.len()` unless the final instruction is truncated,
/// in which case the remaining bytes form one `Invalid` entry.
pub fn disassemble(arch: Arch, code: &[u8], addr: u64) -> Vec<Insn> {
    api_impl::disassemble(arch, code, addr)
}

/// Lookups into the program image that the decompiler cannot answer from the function's
/// own bytes. Every method may return `None`; output must stay valid without them.
pub trait Context {
    /// Name of the function or object that starts exactly at `addr`. PLT stubs resolve
    /// to the imported function's name.
    fn symbol_at(&self, addr: u64) -> Option<String>;

    /// Symbol that contains `addr`, with the offset from its start.
    fn symbol_containing(&self, addr: u64) -> Option<(String, u64)>;

    /// `len` bytes of initialized data at virtual address `addr` (read-only data,
    /// jump tables, string literals). `None` if the range is not backed by file data.
    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>>;

    /// Prototype of the function starting at `addr`, if debug information has one.
    fn signature_at(&self, addr: u64) -> Option<Signature>;

    /// Source line for the instruction at `addr`.
    fn line_at(&self, addr: u64) -> Option<u32>;

    /// Whether the function that starts at `addr` can return to its caller. `Some(false)`
    /// ends the caller's code at every call to it; [`can_return`] answers this from the
    /// function's own code. `None`: not known, which is treated as returning.
    fn returns_at(&self, _addr: u64) -> Option<bool> {
        None
    }

    /// Whether the function that starts at `addr` takes arguments or returns its result
    /// in vector registers. On RISC-V the symbol table says so (a function that does is
    /// marked as using the variant of the calling convention); `Some(false)` is a
    /// function known not to. `None`: not known, and the decompiler goes by what the
    /// code reads and leaves in those registers.
    fn vector_call_at(&self, _addr: u64) -> Option<bool> {
        None
    }
}

/// Can a function with this code return to its caller?
///
/// It can if it contains a return, a jump through a register or memory (which may be a
/// tail call), a jump to other code that can return, or bytes that do not decode. A
/// function without any of these only ever leaves through calls, and such a function
/// does not come back: `abort`, a failed-assertion handler, a wrapper around `exit`.
/// The scan is linear and cautious: a return that is never reached still counts.
pub fn can_return(arch: Arch, code: &[u8], addr: u64, ctx: &dyn Context) -> bool {
    let end = addr + code.len() as u64;
    let insns = disassemble(arch, code, addr);
    let Some(last) = insns.last() else { return true };
    // Running off the end into whatever comes next is not something to reason about.
    if !matches!(last.kind, InsnKind::Call | InsnKind::IndirectCall | InsnKind::Jump | InsnKind::Trap) {
        return true;
    }
    for insn in &insns {
        match insn.kind {
            InsnKind::Ret | InsnKind::IndirectJump | InsnKind::Invalid => return true,
            InsnKind::Jump | InsnKind::CondJump => {
                let Some(target) = insn.target else { return true };
                if target >= addr && target < end {
                    continue;
                }
                // A jump out of the function is a tail call.
                let named_noreturn = ctx.symbol_at(target).is_some_and(|name| cfg::is_noreturn_name(&name));
                if !named_noreturn && ctx.returns_at(target) != Some(false) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// A [`Context`] that knows nothing. Useful for tests and for stripped input.
pub struct NoContext;

impl Context for NoContext {
    fn symbol_at(&self, _addr: u64) -> Option<String> {
        None
    }
    fn symbol_containing(&self, _addr: u64) -> Option<(String, u64)> {
        None
    }
    fn read(&self, _addr: u64, _len: usize) -> Option<Vec<u8>> {
        None
    }
    fn signature_at(&self, _addr: u64) -> Option<Signature> {
        None
    }
    fn line_at(&self, _addr: u64) -> Option<u32> {
        None
    }
}

/// Knobs for [`decompile`].
#[derive(Debug, Clone)]
pub struct Options {
    /// Append `// 0x401136` to each statement line.
    pub show_addrs: bool,
    /// Append `// L42` (source line from [`Context::line_at`]) to each statement line.
    pub show_lines: bool,
    /// Functions with more instructions than this are not decompiled; the result is the
    /// disassembly listing plus a warning.
    pub max_insns: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options { show_addrs: false, show_lines: false, max_insns: 20_000 }
    }
}

/// Which instruction addresses one line of decompiled text came from. Lets a viewer keep
/// the pseudo-C, disassembly and source panes in step, and lets the profiler attribute
/// samples to pseudo-C lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineMap {
    /// 0-based line index into `Decompiled::text`.
    pub line: u32,
    /// Start addresses of the instructions that contributed to this line, ascending.
    pub addrs: Vec<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub insns: usize,
    pub blocks: usize,
    /// `goto` statements left after structuring; 0 means fully structured.
    pub gotos: usize,
    /// Instructions the lifter had no semantics for (emitted as `__asm("...")`).
    pub unlifted: usize,
}

/// Diagnostic: why `goto`s were emitted on this thread so far, with counts.
pub fn goto_reasons() -> Vec<(&'static str, u64)> {
    structure::goto_reasons()
}

/// Result of [`decompile`].
#[derive(Debug, Clone)]
pub struct Decompiled {
    /// Pseudo-C for the whole function, `\n`-separated, starting with the signature.
    pub text: String,
    pub lines: Vec<LineMap>,
    /// Things the reader should know the output gets wrong or leaves out.
    pub warnings: Vec<String>,
    pub stats: Stats,
}

/// Decompile one function.
///
/// * `code` / `addr`: the function's bytes and the virtual address of the first byte.
/// * `info`: debug information for this function, if any. With it, parameters, locals
///   and struct member accesses use their source names and types. Without it, names are
///   synthesized from registers and stack offsets and the ABI's argument registers.
/// * `types`: the table that every [`TypeId`] in `info` and in [`Signature`]s returned
///   by `ctx` indexes into.
pub fn decompile(
    arch: Arch,
    code: &[u8],
    addr: u64,
    info: Option<&FunctionInfo>,
    types: &TypeTable,
    ctx: &dyn Context,
    opts: &Options,
) -> Decompiled {
    api_impl::decompile(arch, code, addr, info, types, ctx, opts)
}

/// One basic block of a function's control-flow graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub start: u64,
    /// One past the last byte of the block.
    pub end: u64,
    /// Start addresses of successor blocks inside the function. For a conditional
    /// branch the taken target comes first, then the fall-through.
    pub succs: Vec<u64>,
    /// True if the block ends in a return, a tail jump out of the function or a trap.
    pub exits: bool,
}

/// Control-flow graph of one function, blocks in address order.
pub fn control_flow(arch: Arch, code: &[u8], addr: u64, ctx: &dyn Context) -> Vec<Block> {
    api_impl::control_flow(arch, code, addr, ctx)
}

/// Development aid: the optimized SSA form of a function as text. Not a stable format.
#[doc(hidden)]
pub fn debug_ir(
    arch: Arch,
    code: &[u8],
    addr: u64,
    info: Option<&FunctionInfo>,
    types: &TypeTable,
    ctx: &dyn Context,
) -> String {
    api_impl::debug_ir(arch, code, addr, info, types, ctx)
}

/// Number of internal panics caught (and turned into degraded results) so far in this
/// process. Test aid.
#[doc(hidden)]
pub fn caught_panics() -> usize {
    api_impl::PANICS.load(std::sync::atomic::Ordering::Relaxed)
}
