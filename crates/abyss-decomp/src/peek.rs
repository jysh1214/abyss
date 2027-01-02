//! A look at the first instructions of a direct callee: argument registers it reads
//! before writing them are parameters. Used only when no prototype is known, and for
//! the integer and float registers only as a lower bound on the number of arguments.
//! The RISC-V vector registers read that way are the vector arguments.

use crate::dis::{decode_all, Raw};
use crate::lift::abi;
use crate::rv::{Op as R, RvInsn};
use crate::rvv::VArg;
use crate::{Arch, Context, InsnKind};
use iced_x86::{InstructionInfoFactory, OpAccess};

/// Registers an RV instruction reads / writes: (int reads, int write, fp reads, fp write).
pub(crate) fn rv_regs(i: &RvInsn) -> ([u8; 3], u8, [u8; 3], u8) {
    let none = 255u8;
    let mut ir = [none; 3];
    let mut iw = none;
    let mut fr = [none; 3];
    let mut fw = none;
    match i.op {
        R::Ext(x) => return crate::rvx::registers(i, x),
        R::Vector => {
            // The integer and float registers a vector instruction names.
            if let Some(v) = crate::rvv::decode(i.raw) {
                let (mut ki, mut kf) = (0, 0);
                for a in &v.args {
                    match a {
                        VArg::X(r) | VArg::Mem(r) if ki < 3 => {
                            ir[ki] = *r;
                            ki += 1;
                        }
                        VArg::F(r) if kf < 3 => {
                            fr[kf] = *r;
                            kf += 1;
                        }
                        _ => {}
                    }
                }
                match v.dst {
                    Some(VArg::X(r)) => iw = r,
                    Some(VArg::F(r)) => fw = r,
                    _ => {}
                }
            }
        }
        R::Lui | R::Auipc | R::Jal => iw = i.rd,
        R::Jalr => {
            ir[0] = i.rs1;
            iw = i.rd;
        }
        R::Beq | R::Bne | R::Blt | R::Bge | R::Bltu | R::Bgeu => ir = [i.rs1, i.rs2, none],
        R::Lb | R::Lh | R::Lw | R::Ld | R::Lbu | R::Lhu | R::Lwu => {
            ir[0] = i.rs1;
            iw = i.rd;
        }
        R::Sb | R::Sh | R::Sw | R::Sd => ir = [i.rs1, i.rs2, none],
        R::Addi
        | R::Slti
        | R::Sltiu
        | R::Xori
        | R::Ori
        | R::Andi
        | R::Slli
        | R::Srli
        | R::Srai
        | R::Addiw
        | R::Slliw
        | R::Srliw
        | R::Sraiw => {
            ir[0] = i.rs1;
            iw = i.rd;
        }
        R::Fl => {
            ir[0] = i.rs1;
            fw = i.rd;
        }
        R::Fs => {
            ir[0] = i.rs1;
            fr[0] = i.rs2;
        }
        R::Fmadd | R::Fmsub | R::Fnmsub | R::Fnmadd => {
            fr = [i.rs1, i.rs2, i.rs3];
            fw = i.rd;
        }
        R::Fadd
        | R::Fsub
        | R::Fmul
        | R::Fdiv
        | R::Fsgnj
        | R::Fsgnjn
        | R::Fsgnjx
        | R::Fmin
        | R::Fmax => {
            fr = [i.rs1, i.rs2, none];
            fw = i.rd;
        }
        R::Fsqrt | R::FcvtFF => {
            fr[0] = i.rs1;
            fw = i.rd;
        }
        R::FcvtToInt | R::FmvToInt | R::Fclass => {
            fr[0] = i.rs1;
            iw = i.rd;
        }
        R::FcvtFromInt | R::FmvFromInt => {
            ir[0] = i.rs1;
            fw = i.rd;
        }
        R::Feq | R::Flt | R::Fle => {
            fr = [i.rs1, i.rs2, none];
            iw = i.rd;
        }
        R::Csrrw | R::Csrrs | R::Csrrc => {
            ir[0] = i.rs1;
            iw = i.rd;
        }
        R::Csrrwi | R::Csrrsi | R::Csrrci => iw = i.rd,
        R::Fence | R::FenceTso | R::FenceI | R::Ecall | R::Ebreak | R::Unimp | R::Invalid => {}
        _ => {
            // register-register integer operations and atomics
            ir = [i.rs1, i.rs2, none];
            iw = i.rd;
        }
    }
    (ir, iw, fr, fw)
}

/// What a look at a callee found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Peek {
    /// Integer and float argument registers the function certainly takes: one past the
    /// highest argument register read before being written.
    pub ints: usize,
    pub fps: usize,
    /// The first integer argument register the function overwrites without having
    /// read it: from there on nothing is an argument.
    pub max_int: Option<usize>,
    /// RISC-V vector registers read before being written, one bit each.
    pub vecs: u32,
}

/// `None` when the code cannot be read or looks variadic.
pub(crate) fn callee_args(arch: Arch, ctx: &dyn Context, target: u64) -> Option<Peek> {
    // As much as can be read, up to a window: the function may be the last thing in
    // its section.
    const WINDOW: usize = 192;
    let code = match ctx.read(target, WINDOW) {
        Some(c) => c,
        None => {
            // The longest readable length, by bisection.
            let (mut lo, mut hi) = (0usize, WINDOW);
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if ctx.read(target, mid).is_some() {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            if lo < 2 {
                return None;
            }
            ctx.read(target, lo)?
        }
    };
    let decs = decode_all(arch, &code, target);
    let abi = abi(arch);
    let mut wr_i = 0u32;
    let mut rd_i = 0u32;
    let mut wr_f = 0u32;
    let mut rd_f = 0u32;
    let (mut wr_v, mut rd_v) = (0u32, 0u32);
    // The RISC-V vector type setting, to know when a result keeps part of what its
    // register held (and so reads it).
    let mut vtype: Option<u16> = None;
    let mut reads_al = false;
    let mut factory = InstructionInfoFactory::new();
    // The last decoded instruction may be cut off by the read window (where the code
    // ends before the window does, a cut instruction does not decode and ends the
    // look anyway).
    let cut = (code.len() == WINDOW) as usize;
    let n = decs.len().saturating_sub(cut).min(48);
    // Integer argument registers overwritten before any branch without having been
    // read: certainly not parameters.
    let mut dead_i = 0u32;
    let mut straight = true;
    for d in &decs[..n] {
        match d.kind {
            InsnKind::Call
            | InsnKind::IndirectCall
            | InsnKind::Jump
            | InsnKind::IndirectJump
            | InsnKind::Ret
            | InsnKind::Trap
            | InsnKind::Invalid => {
                // A leading tail jump / call forwards its own arguments: no evidence.
                break;
            }
            InsnKind::CondJump => {
                if straight {
                    dead_i = wr_i & !rd_i;
                }
                straight = false;
            }
            _ => {}
        }
        match &d.raw {
            Raw::X86(ins) => {
                let info = factory.info(ins);
                let mut w_i = 0u32;
                let mut w_f = 0u32;
                for ur in info.used_registers() {
                    let r = ur.register();
                    let (is_fp, n) = if r.is_gpr() {
                        (false, r.full_register().number() as u32)
                    } else if r.is_xmm() || r.is_ymm() || r.is_zmm() {
                        (true, r.number() as u32)
                    } else {
                        continue;
                    };
                    if n >= 32 {
                        continue;
                    }
                    let (rd, wr) = match ur.access() {
                        OpAccess::Read | OpAccess::CondRead => (true, false),
                        OpAccess::Write | OpAccess::CondWrite => (false, true),
                        OpAccess::ReadWrite | OpAccess::ReadCondWrite => (true, true),
                        _ => (false, false),
                    };
                    let bit = 1u32 << n;
                    if is_fp {
                        if rd && wr_f & bit == 0 {
                            rd_f |= bit;
                        }
                        if wr {
                            w_f |= bit;
                        }
                    } else {
                        if rd && wr_i & bit == 0 {
                            rd_i |= bit;
                            if n == 0 {
                                reads_al = true;
                            }
                        }
                        if wr {
                            w_i |= bit;
                        }
                    }
                }
                wr_i |= w_i;
                wr_f |= w_f;
            }
            Raw::Rv(i) => {
                let (ir, iw, fr, fw) = rv_regs(i);
                for r in ir {
                    if r < 32 && wr_i & (1 << r) == 0 {
                        rd_i |= 1 << r;
                    }
                }
                for r in fr {
                    if r < 32 && wr_f & (1 << r) == 0 {
                        rd_f |= 1 << r;
                    }
                }
                if iw < 32 {
                    wr_i |= 1 << iw;
                }
                if fw < 32 {
                    wr_f |= 1 << fw;
                }
                if i.op.is_vector() {
                    if let Some(v) = crate::rvv::decode(i.raw) {
                        let mut read = |r: u8| {
                            if wr_v & (1 << r) == 0 {
                                rd_v |= 1 << r;
                            }
                        };
                        for a in &v.args {
                            match a {
                                VArg::V(r) => read(*r),
                                VArg::Mask => read(0),
                                VArg::VType(z) => vtype = Some(*z),
                                _ => {}
                            }
                        }
                        if let Some(VArg::V(r)) = v.dst {
                            let keeps = vtype.map(crate::rvv::vtype_keeps).unwrap_or(false) && v.uses_vl;
                            if v.reads_dst || keeps {
                                read(r);
                            }
                            wr_v |= 1 << r;
                        }
                        if v.name == "vsetvl" {
                            vtype = None;
                        }
                    }
                }
            }
            Raw::Bad => break,
        }
    }
    let count = |mask: u32, regs: &[u32]| {
        regs.iter()
            .rposition(|&r| mask & (1 << r) != 0)
            .map(|p| p + 1)
            .unwrap_or(0)
    };
    let ni = count(rd_i, abi.int_args);
    let nf = count(rd_f, abi.fp_args);
    // Variadic prologues spill every argument register.
    if ni == abi.int_args.len() && (arch == Arch::Riscv64 || reads_al) {
        return None;
    }
    if straight {
        dead_i = wr_i & !rd_i;
    }
    let max_i = abi
        .int_args
        .iter()
        .position(|&r| dead_i & (1 << r) != 0)
        .filter(|&m| m >= ni);
    Some(Peek {
        ints: ni,
        fps: nf,
        max_int: max_i,
        vecs: rd_v,
    })
}
