//! RISC-V instruction decoder and formatter for the RVA23 profiles: RV64GC here (I, M,
//! A, F, D, C, Zicsr, Zifencei, and the half precision of Zfh in the same
//! instructions), the vector extension and vector cryptography in [`crate::rvv`], the
//! other scalar extensions, mandatory and optional, and what the supervisor profile
//! adds in [`crate::rvx`].
//!
//! Anything outside those extensions decodes as [`Op::Invalid`] with the length the low
//! bits announce (two bytes unless the low two bits are `11`, then four).
//!
//! Two text styles exist:
//! * [`Style::Alias`] is what the public API prints: compressed instructions are shown
//!   as the base instruction they expand to, with a fixed set of aliases (see
//!   `format_alias`), decimal immediates and hex branch targets.
//! * [`Style::NoAlias`] mirrors `llvm-objdump -M no-aliases` (including `c.` forms) and
//!   exists so the decoder can be checked field by field against objdump.

use crate::InsnKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(clippy::upper_case_acronyms)]
pub enum Op {
    Invalid,
    Lui,
    Auipc,
    Jal,
    Jalr,
    Beq,
    Bne,
    Blt,
    Bge,
    Bltu,
    Bgeu,
    Lb,
    Lh,
    Lw,
    Ld,
    Lbu,
    Lhu,
    Lwu,
    Sb,
    Sh,
    Sw,
    Sd,
    Addi,
    Slti,
    Sltiu,
    Xori,
    Ori,
    Andi,
    Slli,
    Srli,
    Srai,
    Add,
    Sub,
    Sll,
    Slt,
    Sltu,
    Xor,
    Srl,
    Sra,
    Or,
    And,
    Addiw,
    Slliw,
    Srliw,
    Sraiw,
    Addw,
    Subw,
    Sllw,
    Srlw,
    Sraw,
    Fence,
    FenceTso,
    FenceI,
    Ecall,
    Ebreak,
    /// `csrrw x0, cycle, x0`, the canonical 32-bit illegal instruction.
    Unimp,
    Csrrw,
    Csrrs,
    Csrrc,
    Csrrwi,
    Csrrsi,
    Csrrci,
    Mul,
    Mulh,
    Mulhsu,
    Mulhu,
    Div,
    Divu,
    Rem,
    Remu,
    Mulw,
    Divw,
    Divuw,
    Remw,
    Remuw,
    // A extension; `wide` selects .w/.d
    Lr,
    Sc,
    Amoswap,
    Amoadd,
    Amoxor,
    Amoand,
    Amoor,
    Amomin,
    Amomax,
    Amominu,
    Amomaxu,
    // F/D; `dbl` selects .s/.d
    Fl,
    Fs,
    Fmadd,
    Fmsub,
    Fnmsub,
    Fnmadd,
    Fadd,
    Fsub,
    Fmul,
    Fdiv,
    Fsqrt,
    Fsgnj,
    Fsgnjn,
    Fsgnjx,
    Fmin,
    Fmax,
    /// fcvt.{w,wu,l,lu}.{s,d}: float to integer. `imm` holds 0..3 for w,wu,l,lu.
    FcvtToInt,
    /// fcvt.{s,d}.{w,wu,l,lu}: integer to float. `imm` holds 0..3.
    FcvtFromInt,
    /// fcvt.s.d (dbl = false: result single) / fcvt.d.s (dbl = true: result double)
    FcvtFF,
    /// fmv.x.w / fmv.x.d
    FmvToInt,
    /// fmv.w.x / fmv.d.x
    FmvFromInt,
    Feq,
    Flt,
    Fle,
    Fclass,
    /// An instruction of the vector extension; [`crate::rvv::decode`] of `raw` says
    /// which.
    Vector,
    /// An instruction of one of the scalar extensions in [`crate::rvx`].
    Ext(crate::rvx::XOp),
}

/// Which compressed encoding an instruction came from (for the objdump-style printer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum COp {
    None,
    Unimp,
    Addi4spn,
    Fld,
    Lw,
    Ld,
    Fsd,
    Sw,
    Sd,
    Nop,
    Addi,
    Addiw,
    Li,
    Addi16sp,
    Lui,
    Srli,
    Srai,
    Andi,
    Sub,
    Xor,
    Or,
    And,
    Subw,
    Addw,
    J,
    Beqz,
    Bnez,
    Slli,
    Fldsp,
    Lwsp,
    Ldsp,
    Jr,
    Mv,
    Ebreak,
    Jalr,
    Add,
    Fsdsp,
    Swsp,
    Sdsp,
    // Zcb
    Lbu,
    Lhu,
    Lh,
    Sb,
    Sh,
    Mul,
    ZextB,
    SextB,
    ZextH,
    SextH,
    ZextW,
    Not,
    /// Zcmop: `c.mop.N`
    Mop,
}

/// A decoded instruction. Compressed instructions are expanded into the equivalent
/// base instruction (`op`, `rd`, `rs1`, `rs2`, `imm`); `cop` remembers the original.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RvInsn {
    pub op: Op,
    pub cop: COp,
    pub len: u8,
    pub rd: u8,
    pub rs1: u8,
    pub rs2: u8,
    pub rs3: u8,
    /// Immediate, already sign-extended. Branch/jump offsets are pc-relative. For
    /// `lui`/`auipc` this is the full value (`imm20 << 12`, sign-extended).
    pub imm: i64,
    /// Rounding mode field (F/D) — 7 is "dyn".
    pub rm: u8,
    /// CSR number for Zicsr; fence pred/succ packed as `pred << 4 | succ`; aq/rl bits
    /// (`aq << 1 | rl`) for atomics.
    pub aux: u16,
    /// Atomic width: true for `.d`. Float precision: true for double.
    pub wide: bool,
    /// Float precision: half (Zfh). `wide` is false then.
    pub half: bool,
    /// Raw instruction bits.
    pub raw: u32,
}

impl Op {
    /// An instruction of the vector extension.
    pub fn is_vector(self) -> bool {
        self == Op::Vector
    }
}

impl RvInsn {
    fn new(op: Op, len: u8, raw: u32) -> RvInsn {
        RvInsn {
            op,
            cop: COp::None,
            len,
            rd: 0,
            rs1: 0,
            rs2: 0,
            rs3: 0,
            imm: 0,
            rm: 0,
            aux: 0,
            wide: false,
            half: false,
            raw,
        }
    }

    /// `s`, `d` or `h`: the suffix of a floating-point instruction of this precision.
    pub fn fp_suffix(&self) -> &'static str {
        if self.half {
            "h"
        } else if self.wide {
            "d"
        } else {
            "s"
        }
    }
}

pub const XNAMES: [&str; 32] = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];
pub const FNAMES: [&str; 32] = [
    "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2",
    "fa3", "fa4", "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9",
    "fs10", "fs11", "ft8", "ft9", "ft10", "ft11",
];

fn sext(v: u32, bits: u32) -> i64 {
    let sh = 64 - bits;
    (((v as u64) << sh) as i64) >> sh
}

/// Length in bytes announced by the low bits of the first halfword.
pub fn insn_len(lo: u16) -> usize {
    if lo & 3 != 3 {
        2
    } else {
        4
    }
}

/// Decode one instruction from the start of `code`. Returns `None` only when `code`
/// is too short to hold the instruction the length bits announce (or is shorter than
/// two bytes).
pub fn decode(code: &[u8]) -> Option<RvInsn> {
    if code.len() < 2 {
        return None;
    }
    let lo = u16::from_le_bytes([code[0], code[1]]);
    if lo & 3 != 3 {
        return Some(decode16(lo));
    }
    if code.len() < 4 {
        return None;
    }
    let w = u32::from_le_bytes([code[0], code[1], code[2], code[3]]);
    Some(decode32(w))
}

fn valid_rm(rm: u32) -> bool {
    rm <= 4 || rm == 7
}

fn decode32(w: u32) -> RvInsn {
    let opc = w & 0x7f;
    let rd = ((w >> 7) & 31) as u8;
    let f3 = (w >> 12) & 7;
    let rs1 = ((w >> 15) & 31) as u8;
    let rs2 = ((w >> 20) & 31) as u8;
    let f7 = w >> 25;
    let imm_i = ((w as i32) >> 20) as i64;
    let imm_s = ((((w as i32) >> 25) << 5) | ((w >> 7) & 31) as i32) as i64;
    let imm_b = sext(
        ((w >> 31) << 12)
            | (((w >> 7) & 1) << 11)
            | (((w >> 25) & 0x3f) << 5)
            | (((w >> 8) & 0xf) << 1),
        13,
    );
    let imm_u = ((w & 0xffff_f000) as i32) as i64;
    let imm_j = sext(
        ((w >> 31) << 20)
            | (((w >> 12) & 0xff) << 12)
            | (((w >> 20) & 1) << 11)
            | (((w >> 21) & 0x3ff) << 1),
        21,
    );
    let mut i = RvInsn::new(Op::Invalid, 4, w);
    let bad = i;
    if crate::rvv::is_vector_word(w) {
        if crate::rvv::decode(w).is_none() {
            return bad;
        }
        i.op = Op::Vector;
        return i;
    }
    if let Some(x) = crate::rvx::decode32(w) {
        return x;
    }
    i.rd = rd;
    i.rs1 = rs1;
    i.rs2 = rs2;
    let op = match opc {
        0x37 => {
            i.imm = imm_u;
            i.rs1 = 0;
            i.rs2 = 0;
            Op::Lui
        }
        0x17 => {
            i.imm = imm_u;
            i.rs1 = 0;
            i.rs2 = 0;
            Op::Auipc
        }
        0x6f => {
            i.imm = imm_j;
            i.rs1 = 0;
            i.rs2 = 0;
            Op::Jal
        }
        0x67 => {
            if f3 != 0 {
                return bad;
            }
            i.imm = imm_i;
            i.rs2 = 0;
            Op::Jalr
        }
        0x63 => {
            i.imm = imm_b;
            i.rd = 0;
            match f3 {
                0 => Op::Beq,
                1 => Op::Bne,
                4 => Op::Blt,
                5 => Op::Bge,
                6 => Op::Bltu,
                7 => Op::Bgeu,
                _ => return bad,
            }
        }
        0x03 => {
            i.imm = imm_i;
            i.rs2 = 0;
            match f3 {
                0 => Op::Lb,
                1 => Op::Lh,
                2 => Op::Lw,
                3 => Op::Ld,
                4 => Op::Lbu,
                5 => Op::Lhu,
                6 => Op::Lwu,
                _ => return bad,
            }
        }
        0x23 => {
            i.imm = imm_s;
            i.rd = 0;
            match f3 {
                0 => Op::Sb,
                1 => Op::Sh,
                2 => Op::Sw,
                3 => Op::Sd,
                _ => return bad,
            }
        }
        0x13 => {
            i.imm = imm_i;
            i.rs2 = 0;
            match f3 {
                0 => Op::Addi,
                2 => Op::Slti,
                3 => Op::Sltiu,
                4 => Op::Xori,
                6 => Op::Ori,
                7 => Op::Andi,
                1 => {
                    if (w >> 26) != 0 {
                        return bad;
                    }
                    i.imm = ((w >> 20) & 0x3f) as i64;
                    Op::Slli
                }
                _ => {
                    i.imm = ((w >> 20) & 0x3f) as i64;
                    match w >> 26 {
                        0 => Op::Srli,
                        0x10 => Op::Srai,
                        _ => return bad,
                    }
                }
            }
        }
        0x1b => {
            i.imm = imm_i;
            i.rs2 = 0;
            match f3 {
                0 => Op::Addiw,
                1 => {
                    if f7 != 0 {
                        return bad;
                    }
                    i.imm = rs2 as i64;
                    Op::Slliw
                }
                5 => {
                    i.imm = rs2 as i64;
                    match f7 {
                        0 => Op::Srliw,
                        0x20 => Op::Sraiw,
                        _ => return bad,
                    }
                }
                _ => return bad,
            }
        }
        0x33 => match (f7, f3) {
            (0, 0) => Op::Add,
            (0, 1) => Op::Sll,
            (0, 2) => Op::Slt,
            (0, 3) => Op::Sltu,
            (0, 4) => Op::Xor,
            (0, 5) => Op::Srl,
            (0, 6) => Op::Or,
            (0, 7) => Op::And,
            (0x20, 0) => Op::Sub,
            (0x20, 5) => Op::Sra,
            (1, 0) => Op::Mul,
            (1, 1) => Op::Mulh,
            (1, 2) => Op::Mulhsu,
            (1, 3) => Op::Mulhu,
            (1, 4) => Op::Div,
            (1, 5) => Op::Divu,
            (1, 6) => Op::Rem,
            (1, 7) => Op::Remu,
            _ => return bad,
        },
        0x3b => match (f7, f3) {
            (0, 0) => Op::Addw,
            (0, 1) => Op::Sllw,
            (0, 5) => Op::Srlw,
            (0x20, 0) => Op::Subw,
            (0x20, 5) => Op::Sraw,
            (1, 0) => Op::Mulw,
            (1, 4) => Op::Divw,
            (1, 5) => Op::Divuw,
            (1, 6) => Op::Remw,
            (1, 7) => Op::Remuw,
            _ => return bad,
        },
        0x0f => match f3 {
            0 => {
                let fm = w >> 28;
                let pred = (w >> 24) & 15;
                let succ = (w >> 20) & 15;
                i.aux = ((pred << 4) | succ) as u16;
                i.rd = 0;
                i.rs1 = 0;
                i.rs2 = 0;
                if rd != 0 || rs1 != 0 {
                    return bad;
                }
                if fm == 8 && pred == 3 && succ == 3 {
                    Op::FenceTso
                } else if fm == 0 {
                    Op::Fence
                } else {
                    return bad;
                }
            }
            1 => {
                if w != 0x0000_100f {
                    return bad;
                }
                i.rd = 0;
                i.rs1 = 0;
                i.rs2 = 0;
                Op::FenceI
            }
            _ => return bad,
        },
        0x73 => {
            i.rs2 = 0;
            match f3 {
                0 => {
                    i.rd = 0;
                    i.rs1 = 0;
                    match w {
                        0x0000_0073 => Op::Ecall,
                        0x0010_0073 => Op::Ebreak,
                        _ => return bad,
                    }
                }
                4 => return bad,
                _ => {
                    i.aux = (w >> 20) as u16;
                    if w == 0xc000_1073 {
                        i.rd = 0;
                        i.rs1 = 0;
                        Op::Unimp
                    } else {
                        if f3 >= 5 {
                            // zimm lives in the rs1 field
                            i.imm = rs1 as i64;
                            i.rs1 = 0;
                        }
                        match f3 {
                            1 => Op::Csrrw,
                            2 => Op::Csrrs,
                            3 => Op::Csrrc,
                            5 => Op::Csrrwi,
                            6 => Op::Csrrsi,
                            _ => Op::Csrrci,
                        }
                    }
                }
            }
        }
        0x2f => {
            i.wide = match f3 {
                2 => false,
                3 => true,
                _ => return bad,
            };
            i.aux = ((w >> 25) & 3) as u16;
            match w >> 27 {
                2 => {
                    if rs2 != 0 {
                        return bad;
                    }
                    Op::Lr
                }
                3 => Op::Sc,
                1 => Op::Amoswap,
                0 => Op::Amoadd,
                4 => Op::Amoxor,
                12 => Op::Amoand,
                8 => Op::Amoor,
                16 => Op::Amomin,
                20 => Op::Amomax,
                24 => Op::Amominu,
                28 => Op::Amomaxu,
                _ => return bad,
            }
        }
        0x07 => {
            i.imm = imm_i;
            i.rs2 = 0;
            i.wide = match f3 {
                2 => false,
                3 => true,
                _ => return bad,
            };
            Op::Fl
        }
        0x27 => {
            i.imm = imm_s;
            i.rd = 0;
            i.wide = match f3 {
                2 => false,
                3 => true,
                _ => return bad,
            };
            Op::Fs
        }
        0x43 | 0x47 | 0x4b | 0x4f => {
            let fmt = (w >> 25) & 3;
            if fmt > 2 || !valid_rm(f3) {
                return bad;
            }
            i.wide = fmt == 1;
            i.half = fmt == 2;
            i.rs3 = (w >> 27) as u8;
            i.rm = f3 as u8;
            match opc {
                0x43 => Op::Fmadd,
                0x47 => Op::Fmsub,
                0x4b => Op::Fnmsub,
                _ => Op::Fnmadd,
            }
        }
        0x53 => {
            let fmt = f7 & 3;
            if fmt > 2 {
                return bad;
            }
            i.wide = fmt == 1;
            i.half = fmt == 2;
            i.rm = f3 as u8;
            match f7 >> 2 {
                0x00 | 0x01 | 0x02 | 0x03 => {
                    if !valid_rm(f3) {
                        return bad;
                    }
                    match f7 >> 2 {
                        0 => Op::Fadd,
                        1 => Op::Fsub,
                        2 => Op::Fmul,
                        _ => Op::Fdiv,
                    }
                }
                0x0b => {
                    if rs2 != 0 || !valid_rm(f3) {
                        return bad;
                    }
                    i.rs2 = 0;
                    Op::Fsqrt
                }
                0x04 => {
                    i.rm = 0;
                    match f3 {
                        0 => Op::Fsgnj,
                        1 => Op::Fsgnjn,
                        2 => Op::Fsgnjx,
                        _ => return bad,
                    }
                }
                0x05 => {
                    i.rm = 0;
                    match f3 {
                        0 => Op::Fmin,
                        1 => Op::Fmax,
                        _ => return bad,
                    }
                }
                0x18 => {
                    if rs2 > 3 || !valid_rm(f3) {
                        return bad;
                    }
                    i.imm = rs2 as i64;
                    i.rs2 = 0;
                    Op::FcvtToInt
                }
                0x1a => {
                    if rs2 > 3 || !valid_rm(f3) {
                        return bad;
                    }
                    i.imm = rs2 as i64;
                    i.rs2 = 0;
                    Op::FcvtFromInt
                }
                0x1c => {
                    if rs2 != 0 {
                        return bad;
                    }
                    i.rm = 0;
                    match f3 {
                        // fmv.x.h is decoded with Zfhmin.
                        0 if !i.half => Op::FmvToInt,
                        1 => Op::Fclass,
                        _ => return bad,
                    }
                }
                0x1e => {
                    if rs2 != 0 || f3 != 0 || i.half {
                        return bad;
                    }
                    i.rm = 0;
                    Op::FmvFromInt
                }
                0x14 => {
                    i.rm = 0;
                    match f3 {
                        2 => Op::Feq,
                        1 => Op::Flt,
                        0 => Op::Fle,
                        _ => return bad,
                    }
                }
                0x08 => {
                    // fcvt.s.d: fmt = 0 (S result), rs2 = 1; fcvt.d.s: fmt = 1, rs2 = 0
                    if !valid_rm(f3) {
                        return bad;
                    }
                    if (fmt == 0 && rs2 == 1) || (fmt == 1 && rs2 == 0) {
                        i.rs2 = 0;
                        Op::FcvtFF
                    } else {
                        return bad;
                    }
                }
                _ => return bad,
            }
        }
        _ => return bad,
    };
    i.op = op;
    i
}

fn decode16(w16: u16) -> RvInsn {
    if let Some(x) = crate::rvx::decode16(w16) {
        return x;
    }
    let w = w16 as u32;
    let mut i = RvInsn::new(Op::Invalid, 2, w);
    let bad = i;
    let f3 = (w >> 13) & 7;
    let b = |n: u32| (w >> n) & 1;
    let rdp = (((w >> 2) & 7) + 8) as u8;
    let rs1p = (((w >> 7) & 7) + 8) as u8;
    let rdf = ((w >> 7) & 31) as u8;
    let rs2f = ((w >> 2) & 31) as u8;
    let imm6 = sext((b(12) << 5) | ((w >> 2) & 31), 6);
    let shamt = ((b(12) << 5) | ((w >> 2) & 31)) as i64;
    match (w & 3, f3) {
        (0, 0) => {
            if w == 0 {
                i.op = Op::Unimp;
                i.cop = COp::Unimp;
                return i;
            }
            let imm = (((w >> 7) & 0xf) << 6) | (((w >> 11) & 3) << 4) | (b(5) << 3) | (b(6) << 2);
            if imm == 0 {
                return bad;
            }
            i.op = Op::Addi;
            i.cop = COp::Addi4spn;
            i.rd = rdp;
            i.rs1 = 2;
            i.imm = imm as i64;
        }
        (0, 1) | (0, 3) | (0, 5) | (0, 7) => {
            let off = (((w >> 10) & 7) << 3) | (((w >> 5) & 3) << 6);
            i.imm = off as i64;
            i.rs1 = rs1p;
            match f3 {
                1 => {
                    i.op = Op::Fl;
                    i.cop = COp::Fld;
                    i.wide = true;
                    i.rd = rdp;
                }
                3 => {
                    i.op = Op::Ld;
                    i.cop = COp::Ld;
                    i.rd = rdp;
                }
                5 => {
                    i.op = Op::Fs;
                    i.cop = COp::Fsd;
                    i.wide = true;
                    i.rs2 = rdp;
                }
                _ => {
                    i.op = Op::Sd;
                    i.cop = COp::Sd;
                    i.rs2 = rdp;
                }
            }
        }
        (0, 2) | (0, 6) => {
            let off = (((w >> 10) & 7) << 3) | (b(6) << 2) | (b(5) << 6);
            i.imm = off as i64;
            i.rs1 = rs1p;
            if f3 == 2 {
                i.op = Op::Lw;
                i.cop = COp::Lw;
                i.rd = rdp;
            } else {
                i.op = Op::Sw;
                i.cop = COp::Sw;
                i.rs2 = rdp;
            }
        }
        (0, _) => return bad,
        (1, 0) => {
            i.op = Op::Addi;
            i.rd = rdf;
            i.rs1 = rdf;
            i.imm = imm6;
            i.cop = if rdf == 0 { COp::Nop } else { COp::Addi };
        }
        (1, 1) => {
            if rdf == 0 {
                return bad;
            }
            i.op = Op::Addiw;
            i.cop = COp::Addiw;
            i.rd = rdf;
            i.rs1 = rdf;
            i.imm = imm6;
        }
        (1, 2) => {
            i.op = Op::Addi;
            i.cop = COp::Li;
            i.rd = rdf;
            i.rs1 = 0;
            i.imm = imm6;
        }
        (1, 3) => {
            if rdf == 2 {
                let imm = sext(
                    (b(12) << 9) | (b(6) << 4) | (b(5) << 6) | (((w >> 3) & 3) << 7) | (b(2) << 5),
                    10,
                );
                if imm == 0 {
                    return bad;
                }
                i.op = Op::Addi;
                i.cop = COp::Addi16sp;
                i.rd = 2;
                i.rs1 = 2;
                i.imm = imm;
            } else {
                let imm = sext((b(12) << 17) | (((w >> 2) & 31) << 12), 18);
                if imm == 0 {
                    return bad;
                }
                i.op = Op::Lui;
                i.cop = COp::Lui;
                i.rd = rdf;
                i.imm = imm;
            }
        }
        (1, 4) => {
            i.rd = rs1p;
            i.rs1 = rs1p;
            match (w >> 10) & 3 {
                0 => {
                    i.op = Op::Srli;
                    i.cop = COp::Srli;
                    i.imm = shamt;
                }
                1 => {
                    i.op = Op::Srai;
                    i.cop = COp::Srai;
                    i.imm = shamt;
                }
                2 => {
                    i.op = Op::Andi;
                    i.cop = COp::Andi;
                    i.imm = imm6;
                }
                _ => {
                    i.rs2 = rdp;
                    let (op, cop) = match (b(12), (w >> 5) & 3) {
                        (0, 0) => (Op::Sub, COp::Sub),
                        (0, 1) => (Op::Xor, COp::Xor),
                        (0, 2) => (Op::Or, COp::Or),
                        (0, _) => (Op::And, COp::And),
                        (_, 0) => (Op::Subw, COp::Subw),
                        (_, 1) => (Op::Addw, COp::Addw),
                        _ => return bad,
                    };
                    i.op = op;
                    i.cop = cop;
                }
            }
        }
        (1, 5) => {
            let imm = sext(
                (b(12) << 11)
                    | (b(11) << 4)
                    | (((w >> 9) & 3) << 8)
                    | (b(8) << 10)
                    | (b(7) << 6)
                    | (b(6) << 7)
                    | (((w >> 3) & 7) << 1)
                    | (b(2) << 5),
                12,
            );
            i.op = Op::Jal;
            i.cop = COp::J;
            i.rd = 0;
            i.imm = imm;
        }
        (1, _) => {
            let imm = sext(
                (b(12) << 8)
                    | (((w >> 10) & 3) << 3)
                    | (((w >> 5) & 3) << 6)
                    | (((w >> 3) & 3) << 1)
                    | (b(2) << 5),
                9,
            );
            i.rs1 = rs1p;
            i.rs2 = 0;
            i.imm = imm;
            if f3 == 6 {
                i.op = Op::Beq;
                i.cop = COp::Beqz;
            } else {
                i.op = Op::Bne;
                i.cop = COp::Bnez;
            }
        }
        (2, 0) => {
            i.op = Op::Slli;
            i.cop = COp::Slli;
            i.rd = rdf;
            i.rs1 = rdf;
            i.imm = shamt;
        }
        (2, 1) | (2, 3) => {
            let off = (b(12) << 5) | (((w >> 5) & 3) << 3) | (((w >> 2) & 7) << 6);
            i.imm = off as i64;
            i.rs1 = 2;
            i.rd = rdf;
            if f3 == 1 {
                i.op = Op::Fl;
                i.cop = COp::Fldsp;
                i.wide = true;
            } else {
                if rdf == 0 {
                    return bad;
                }
                i.op = Op::Ld;
                i.cop = COp::Ldsp;
            }
        }
        (2, 2) => {
            if rdf == 0 {
                return bad;
            }
            let off = (b(12) << 5) | (((w >> 4) & 7) << 2) | (((w >> 2) & 3) << 6);
            i.imm = off as i64;
            i.rs1 = 2;
            i.rd = rdf;
            i.op = Op::Lw;
            i.cop = COp::Lwsp;
        }
        (2, 4) => match (b(12), rdf, rs2f) {
            (0, 0, 0) => return bad,
            (0, _, 0) => {
                i.op = Op::Jalr;
                i.cop = COp::Jr;
                i.rd = 0;
                i.rs1 = rdf;
            }
            (0, _, _) => {
                // c.mv expands to add rd, x0, rs2
                i.op = Op::Add;
                i.cop = COp::Mv;
                i.rd = rdf;
                i.rs1 = 0;
                i.rs2 = rs2f;
            }
            (_, 0, 0) => {
                i.op = Op::Ebreak;
                i.cop = COp::Ebreak;
            }
            (_, _, 0) => {
                i.op = Op::Jalr;
                i.cop = COp::Jalr;
                i.rd = 1;
                i.rs1 = rdf;
            }
            _ => {
                i.op = Op::Add;
                i.cop = COp::Add;
                i.rd = rdf;
                i.rs1 = rdf;
                i.rs2 = rs2f;
            }
        },
        (2, 5) | (2, 7) => {
            let off = (((w >> 10) & 7) << 3) | (((w >> 7) & 7) << 6);
            i.imm = off as i64;
            i.rs1 = 2;
            i.rs2 = rs2f;
            if f3 == 5 {
                i.op = Op::Fs;
                i.cop = COp::Fsdsp;
                i.wide = true;
            } else {
                i.op = Op::Sd;
                i.cop = COp::Sdsp;
            }
        }
        (2, _) => {
            let off = (((w >> 9) & 0xf) << 2) | (((w >> 7) & 3) << 6);
            i.imm = off as i64;
            i.rs1 = 2;
            i.rs2 = rs2f;
            i.op = Op::Sw;
            i.cop = COp::Swsp;
        }
        _ => return bad,
    }
    i
}

/// Classification and direct target of an instruction at `addr`.
pub fn classify(i: &RvInsn, addr: u64) -> (InsnKind, Option<u64>) {
    match i.op {
        Op::Invalid => (InsnKind::Invalid, None),
        Op::Jal => {
            let t = addr.wrapping_add(i.imm as u64);
            if i.rd == 0 {
                (InsnKind::Jump, Some(t))
            } else {
                (InsnKind::Call, Some(t))
            }
        }
        Op::Jalr => {
            if i.rd == 0 {
                if i.rs1 == 1 && i.imm == 0 {
                    (InsnKind::Ret, None)
                } else {
                    (InsnKind::IndirectJump, None)
                }
            } else {
                (InsnKind::IndirectCall, None)
            }
        }
        Op::Beq | Op::Bne | Op::Blt | Op::Bge | Op::Bltu | Op::Bgeu => {
            (InsnKind::CondJump, Some(addr.wrapping_add(i.imm as u64)))
        }
        Op::Ebreak | Op::Unimp => (InsnKind::Trap, None),
        Op::Ext(x) if x.leaves() => (InsnKind::Trap, None),
        _ => (InsnKind::Other, None),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    Alias,
    NoAlias,
}

fn x(r: u8) -> &'static str {
    XNAMES[(r & 31) as usize]
}
fn f(r: u8) -> &'static str {
    FNAMES[(r & 31) as usize]
}

/// Names of the control and status registers, by number, as `llvm-objdump` prints them
/// for RV64.
const CSR_NAMES: [(u16, &str); 308] = [
    (0x001, "fflags"), (0x002, "frm"), (0x003, "fcsr"), (0x008, "vstart"), (0x009, "vxsat"),
    (0x00a, "vxrm"), (0x00f, "vcsr"), (0x011, "ssp"), (0x015, "seed"), (0x017, "jvt"),
    (0x100, "sstatus"), (0x104, "sie"), (0x105, "stvec"), (0x106, "scounteren"),
    (0x10a, "senvcfg"), (0x10c, "sstateen0"), (0x10d, "sstateen1"), (0x10e, "sstateen2"),
    (0x10f, "sstateen3"), (0x120, "scountinhibit"), (0x140, "sscratch"), (0x141, "sepc"),
    (0x142, "scause"), (0x143, "stval"), (0x144, "sip"), (0x14d, "stimecmp"),
    (0x14e, "sctrctl"), (0x14f, "sctrstatus"), (0x150, "siselect"), (0x151, "sireg"),
    (0x152, "sireg2"), (0x153, "sireg3"), (0x155, "sireg4"), (0x156, "sireg5"),
    (0x157, "sireg6"), (0x15c, "stopei"), (0x15f, "sctrdepth"), (0x180, "satp"),
    (0x181, "srmcfg"), (0x200, "vsstatus"), (0x204, "vsie"), (0x205, "vstvec"),
    (0x240, "vsscratch"), (0x241, "vsepc"), (0x242, "vscause"), (0x243, "vstval"),
    (0x244, "vsip"), (0x24d, "vstimecmp"), (0x24e, "vsctrctl"), (0x250, "vsiselect"),
    (0x251, "vsireg"), (0x252, "vsireg2"), (0x253, "vsireg3"), (0x255, "vsireg4"),
    (0x256, "vsireg5"), (0x257, "vsireg6"), (0x25c, "vstopei"), (0x280, "vsatp"),
    (0x300, "mstatus"), (0x301, "misa"), (0x302, "medeleg"), (0x303, "mideleg"), (0x304, "mie"),
    (0x305, "mtvec"), (0x306, "mcounteren"), (0x308, "mvien"), (0x309, "mvip"),
    (0x30a, "menvcfg"), (0x30c, "mstateen0"), (0x30d, "mstateen1"), (0x30e, "mstateen2"),
    (0x30f, "mstateen3"), (0x320, "mcountinhibit"), (0x321, "mcyclecfg"),
    (0x322, "minstretcfg"), (0x323, "mhpmevent3"), (0x324, "mhpmevent4"), (0x325, "mhpmevent5"),
    (0x326, "mhpmevent6"), (0x327, "mhpmevent7"), (0x328, "mhpmevent8"), (0x329, "mhpmevent9"),
    (0x32a, "mhpmevent10"), (0x32b, "mhpmevent11"), (0x32c, "mhpmevent12"),
    (0x32d, "mhpmevent13"), (0x32e, "mhpmevent14"), (0x32f, "mhpmevent15"),
    (0x330, "mhpmevent16"), (0x331, "mhpmevent17"), (0x332, "mhpmevent18"),
    (0x333, "mhpmevent19"), (0x334, "mhpmevent20"), (0x335, "mhpmevent21"),
    (0x336, "mhpmevent22"), (0x337, "mhpmevent23"), (0x338, "mhpmevent24"),
    (0x339, "mhpmevent25"), (0x33a, "mhpmevent26"), (0x33b, "mhpmevent27"),
    (0x33c, "mhpmevent28"), (0x33d, "mhpmevent29"), (0x33e, "mhpmevent30"),
    (0x33f, "mhpmevent31"), (0x340, "mscratch"), (0x341, "mepc"), (0x342, "mcause"),
    (0x343, "mtval"), (0x344, "mip"), (0x34a, "mtinst"), (0x34b, "mtval2"), (0x34e, "mctrctl"),
    (0x350, "miselect"), (0x351, "mireg"), (0x352, "mireg2"), (0x353, "mireg3"),
    (0x355, "mireg4"), (0x356, "mireg5"), (0x357, "mireg6"), (0x35c, "mtopei"),
    (0x3a0, "pmpcfg0"), (0x3a2, "pmpcfg2"), (0x3a4, "pmpcfg4"), (0x3a6, "pmpcfg6"),
    (0x3a8, "pmpcfg8"), (0x3aa, "pmpcfg10"), (0x3ac, "pmpcfg12"), (0x3ae, "pmpcfg14"),
    (0x3b0, "pmpaddr0"), (0x3b1, "pmpaddr1"), (0x3b2, "pmpaddr2"), (0x3b3, "pmpaddr3"),
    (0x3b4, "pmpaddr4"), (0x3b5, "pmpaddr5"), (0x3b6, "pmpaddr6"), (0x3b7, "pmpaddr7"),
    (0x3b8, "pmpaddr8"), (0x3b9, "pmpaddr9"), (0x3ba, "pmpaddr10"), (0x3bb, "pmpaddr11"),
    (0x3bc, "pmpaddr12"), (0x3bd, "pmpaddr13"), (0x3be, "pmpaddr14"), (0x3bf, "pmpaddr15"),
    (0x3c0, "pmpaddr16"), (0x3c1, "pmpaddr17"), (0x3c2, "pmpaddr18"), (0x3c3, "pmpaddr19"),
    (0x3c4, "pmpaddr20"), (0x3c5, "pmpaddr21"), (0x3c6, "pmpaddr22"), (0x3c7, "pmpaddr23"),
    (0x3c8, "pmpaddr24"), (0x3c9, "pmpaddr25"), (0x3ca, "pmpaddr26"), (0x3cb, "pmpaddr27"),
    (0x3cc, "pmpaddr28"), (0x3cd, "pmpaddr29"), (0x3ce, "pmpaddr30"), (0x3cf, "pmpaddr31"),
    (0x3d0, "pmpaddr32"), (0x3d1, "pmpaddr33"), (0x3d2, "pmpaddr34"), (0x3d3, "pmpaddr35"),
    (0x3d4, "pmpaddr36"), (0x3d5, "pmpaddr37"), (0x3d6, "pmpaddr38"), (0x3d7, "pmpaddr39"),
    (0x3d8, "pmpaddr40"), (0x3d9, "pmpaddr41"), (0x3da, "pmpaddr42"), (0x3db, "pmpaddr43"),
    (0x3dc, "pmpaddr44"), (0x3dd, "pmpaddr45"), (0x3de, "pmpaddr46"), (0x3df, "pmpaddr47"),
    (0x3e0, "pmpaddr48"), (0x3e1, "pmpaddr49"), (0x3e2, "pmpaddr50"), (0x3e3, "pmpaddr51"),
    (0x3e4, "pmpaddr52"), (0x3e5, "pmpaddr53"), (0x3e6, "pmpaddr54"), (0x3e7, "pmpaddr55"),
    (0x3e8, "pmpaddr56"), (0x3e9, "pmpaddr57"), (0x3ea, "pmpaddr58"), (0x3eb, "pmpaddr59"),
    (0x3ec, "pmpaddr60"), (0x3ed, "pmpaddr61"), (0x3ee, "pmpaddr62"), (0x3ef, "pmpaddr63"),
    (0x5a8, "scontext"), (0x600, "hstatus"), (0x602, "hedeleg"), (0x603, "hideleg"),
    (0x604, "hie"), (0x605, "htimedelta"), (0x606, "hcounteren"), (0x607, "hgeie"),
    (0x608, "hvien"), (0x609, "hvictl"), (0x60a, "henvcfg"), (0x60c, "hstateen0"),
    (0x60d, "hstateen1"), (0x60e, "hstateen2"), (0x60f, "hstateen3"), (0x643, "htval"),
    (0x644, "hip"), (0x645, "hvip"), (0x646, "hviprio1"), (0x647, "hviprio2"),
    (0x64a, "htinst"), (0x680, "hgatp"), (0x6a8, "hcontext"), (0x740, "mnscratch"),
    (0x741, "mnepc"), (0x742, "mncause"), (0x744, "mnstatus"), (0x747, "mseccfg"),
    (0x7a0, "tselect"), (0x7a1, "tdata1"), (0x7a2, "tdata2"), (0x7a3, "tdata3"),
    (0x7a4, "tinfo"), (0x7a5, "tcontrol"), (0x7a8, "mcontext"), (0x7aa, "mscontext"),
    (0x7b0, "dcsr"), (0x7b1, "dpc"), (0x7b2, "dscratch0"), (0x7b3, "dscratch1"),
    (0xb00, "mcycle"), (0xb02, "minstret"), (0xb03, "mhpmcounter3"), (0xb04, "mhpmcounter4"),
    (0xb05, "mhpmcounter5"), (0xb06, "mhpmcounter6"), (0xb07, "mhpmcounter7"),
    (0xb08, "mhpmcounter8"), (0xb09, "mhpmcounter9"), (0xb0a, "mhpmcounter10"),
    (0xb0b, "mhpmcounter11"), (0xb0c, "mhpmcounter12"), (0xb0d, "mhpmcounter13"),
    (0xb0e, "mhpmcounter14"), (0xb0f, "mhpmcounter15"), (0xb10, "mhpmcounter16"),
    (0xb11, "mhpmcounter17"), (0xb12, "mhpmcounter18"), (0xb13, "mhpmcounter19"),
    (0xb14, "mhpmcounter20"), (0xb15, "mhpmcounter21"), (0xb16, "mhpmcounter22"),
    (0xb17, "mhpmcounter23"), (0xb18, "mhpmcounter24"), (0xb19, "mhpmcounter25"),
    (0xb1a, "mhpmcounter26"), (0xb1b, "mhpmcounter27"), (0xb1c, "mhpmcounter28"),
    (0xb1d, "mhpmcounter29"), (0xb1e, "mhpmcounter30"), (0xb1f, "mhpmcounter31"),
    (0xc00, "cycle"), (0xc01, "time"), (0xc02, "instret"), (0xc03, "hpmcounter3"),
    (0xc04, "hpmcounter4"), (0xc05, "hpmcounter5"), (0xc06, "hpmcounter6"),
    (0xc07, "hpmcounter7"), (0xc08, "hpmcounter8"), (0xc09, "hpmcounter9"),
    (0xc0a, "hpmcounter10"), (0xc0b, "hpmcounter11"), (0xc0c, "hpmcounter12"),
    (0xc0d, "hpmcounter13"), (0xc0e, "hpmcounter14"), (0xc0f, "hpmcounter15"),
    (0xc10, "hpmcounter16"), (0xc11, "hpmcounter17"), (0xc12, "hpmcounter18"),
    (0xc13, "hpmcounter19"), (0xc14, "hpmcounter20"), (0xc15, "hpmcounter21"),
    (0xc16, "hpmcounter22"), (0xc17, "hpmcounter23"), (0xc18, "hpmcounter24"),
    (0xc19, "hpmcounter25"), (0xc1a, "hpmcounter26"), (0xc1b, "hpmcounter27"),
    (0xc1c, "hpmcounter28"), (0xc1d, "hpmcounter29"), (0xc1e, "hpmcounter30"),
    (0xc1f, "hpmcounter31"), (0xc20, "vl"), (0xc21, "vtype"), (0xc22, "vlenb"),
    (0xda0, "scountovf"), (0xdb0, "stopi"), (0xe12, "hgeip"), (0xeb0, "vstopi"),
    (0xf11, "mvendorid"), (0xf12, "marchid"), (0xf13, "mimpid"), (0xf14, "mhartid"),
    (0xf15, "mconfigptr"), (0xfb0, "mtopi"),
];

pub(crate) fn csr_name(n: u16) -> String {
    match CSR_NAMES.binary_search_by_key(&n, |e| e.0) {
        Ok(k) => CSR_NAMES[k].1.to_string(),
        Err(_) => format!("0x{n:x}"),
    }
}

fn rm_name(rm: u8) -> &'static str {
    match rm {
        0 => "rne",
        1 => "rtz",
        2 => "rdn",
        3 => "rup",
        4 => "rmm",
        _ => "dyn",
    }
}

fn fence_set(v: u16) -> String {
    let mut s = String::new();
    if v & 8 != 0 {
        s.push('i');
    }
    if v & 4 != 0 {
        s.push('o');
    }
    if v & 2 != 0 {
        s.push('r');
    }
    if v & 1 != 0 {
        s.push('w');
    }
    if s.is_empty() {
        s.push('0');
    }
    s
}

/// Number formatting differs between the styles: objdump prints hex everywhere.
struct Num(Style);
impl Num {
    fn i(&self, v: i64) -> String {
        match self.0 {
            Style::Alias => format!("{v}"),
            Style::NoAlias => {
                if v < 0 {
                    format!("-0x{:x}", v.unsigned_abs())
                } else {
                    format!("0x{v:x}")
                }
            }
        }
    }
}

fn base_mnemonic(i: &RvInsn) -> String {
    let fp = |s: &str| format!("{s}.{}", i.fp_suffix());
    let amo = |s: &str| {
        let sfx = match i.aux & 3 {
            0 => "",
            1 => ".rl",
            2 => ".aq",
            _ => ".aqrl",
        };
        format!("{s}.{}{sfx}", if i.wide { "d" } else { "w" })
    };
    let s = match i.op {
        Op::Ext(x) => return crate::rvx::mnemonic(i, x),
        Op::Invalid | Op::Vector => "<unknown>",
        Op::Lui => "lui",
        Op::Auipc => "auipc",
        Op::Jal => "jal",
        Op::Jalr => "jalr",
        Op::Beq => "beq",
        Op::Bne => "bne",
        Op::Blt => "blt",
        Op::Bge => "bge",
        Op::Bltu => "bltu",
        Op::Bgeu => "bgeu",
        Op::Lb => "lb",
        Op::Lh => "lh",
        Op::Lw => "lw",
        Op::Ld => "ld",
        Op::Lbu => "lbu",
        Op::Lhu => "lhu",
        Op::Lwu => "lwu",
        Op::Sb => "sb",
        Op::Sh => "sh",
        Op::Sw => "sw",
        Op::Sd => "sd",
        Op::Addi => "addi",
        Op::Slti => "slti",
        Op::Sltiu => "sltiu",
        Op::Xori => "xori",
        Op::Ori => "ori",
        Op::Andi => "andi",
        Op::Slli => "slli",
        Op::Srli => "srli",
        Op::Srai => "srai",
        Op::Add => "add",
        Op::Sub => "sub",
        Op::Sll => "sll",
        Op::Slt => "slt",
        Op::Sltu => "sltu",
        Op::Xor => "xor",
        Op::Srl => "srl",
        Op::Sra => "sra",
        Op::Or => "or",
        Op::And => "and",
        Op::Addiw => "addiw",
        Op::Slliw => "slliw",
        Op::Srliw => "srliw",
        Op::Sraiw => "sraiw",
        Op::Addw => "addw",
        Op::Subw => "subw",
        Op::Sllw => "sllw",
        Op::Srlw => "srlw",
        Op::Sraw => "sraw",
        Op::Fence => "fence",
        Op::FenceTso => "fence.tso",
        Op::FenceI => "fence.i",
        Op::Ecall => "ecall",
        Op::Ebreak => "ebreak",
        Op::Unimp => "unimp",
        Op::Csrrw => "csrrw",
        Op::Csrrs => "csrrs",
        Op::Csrrc => "csrrc",
        Op::Csrrwi => "csrrwi",
        Op::Csrrsi => "csrrsi",
        Op::Csrrci => "csrrci",
        Op::Mul => "mul",
        Op::Mulh => "mulh",
        Op::Mulhsu => "mulhsu",
        Op::Mulhu => "mulhu",
        Op::Div => "div",
        Op::Divu => "divu",
        Op::Rem => "rem",
        Op::Remu => "remu",
        Op::Mulw => "mulw",
        Op::Divw => "divw",
        Op::Divuw => "divuw",
        Op::Remw => "remw",
        Op::Remuw => "remuw",
        Op::Lr => return amo("lr"),
        Op::Sc => return amo("sc"),
        Op::Amoswap => return amo("amoswap"),
        Op::Amoadd => return amo("amoadd"),
        Op::Amoxor => return amo("amoxor"),
        Op::Amoand => return amo("amoand"),
        Op::Amoor => return amo("amoor"),
        Op::Amomin => return amo("amomin"),
        Op::Amomax => return amo("amomax"),
        Op::Amominu => return amo("amominu"),
        Op::Amomaxu => return amo("amomaxu"),
        Op::Fl => return if i.wide { "fld".into() } else { "flw".into() },
        Op::Fs => return if i.wide { "fsd".into() } else { "fsw".into() },
        Op::Fmadd => return fp("fmadd"),
        Op::Fmsub => return fp("fmsub"),
        Op::Fnmsub => return fp("fnmsub"),
        Op::Fnmadd => return fp("fnmadd"),
        Op::Fadd => return fp("fadd"),
        Op::Fsub => return fp("fsub"),
        Op::Fmul => return fp("fmul"),
        Op::Fdiv => return fp("fdiv"),
        Op::Fsqrt => return fp("fsqrt"),
        Op::Fsgnj => return fp("fsgnj"),
        Op::Fsgnjn => return fp("fsgnjn"),
        Op::Fsgnjx => return fp("fsgnjx"),
        Op::Fmin => return fp("fmin"),
        Op::Fmax => return fp("fmax"),
        Op::FcvtToInt => {
            let t = ["w", "wu", "l", "lu"][(i.imm & 3) as usize];
            return format!("fcvt.{t}.{}", i.fp_suffix());
        }
        Op::FcvtFromInt => {
            let t = ["w", "wu", "l", "lu"][(i.imm & 3) as usize];
            return format!("fcvt.{}.{t}", i.fp_suffix());
        }
        Op::FcvtFF => {
            return if i.wide {
                "fcvt.d.s".into()
            } else {
                "fcvt.s.d".into()
            }
        }
        Op::FmvToInt => {
            return if i.wide {
                "fmv.x.d".into()
            } else {
                "fmv.x.w".into()
            }
        }
        Op::FmvFromInt => {
            return if i.wide {
                "fmv.d.x".into()
            } else {
                "fmv.w.x".into()
            }
        }
        Op::Feq => return fp("feq"),
        Op::Flt => return fp("flt"),
        Op::Fle => return fp("fle"),
        Op::Fclass => return fp("fclass"),
    };
    s.to_string()
}

/// Operands of the base (expanded) form. In the objdump style the rounding mode is
/// printed even when it is `dyn`, as `llvm-objdump -M no-aliases` does.
fn base_operands(i: &RvInsn, addr: u64, st: Style) -> String {
    let n = Num(st);
    let tgt = || format!("0x{:x}", addr.wrapping_add(i.imm as u64));
    let rm = || -> String {
        match st {
            Style::NoAlias => format!(", {}", rm_name(i.rm)),
            Style::Alias => {
                if i.rm == 7 {
                    String::new()
                } else {
                    format!(", {}", rm_name(i.rm))
                }
            }
        }
    };
    match i.op {
        Op::Ext(x) => crate::rvx::operands(i, x, st),
        Op::Invalid
        | Op::Vector
        | Op::Ecall
        | Op::Ebreak
        | Op::Unimp
        | Op::FenceI
        | Op::FenceTso => String::new(),
        Op::Lui | Op::Auipc => format!("{}, 0x{:x}", x(i.rd), ((i.imm >> 12) as u64) & 0xfffff),
        Op::Jal => format!("{}, {}", x(i.rd), tgt()),
        Op::Jalr => format!("{}, {}({})", x(i.rd), n.i(i.imm), x(i.rs1)),
        Op::Beq | Op::Bne | Op::Blt | Op::Bge | Op::Bltu | Op::Bgeu => {
            format!("{}, {}, {}", x(i.rs1), x(i.rs2), tgt())
        }
        Op::Lb | Op::Lh | Op::Lw | Op::Ld | Op::Lbu | Op::Lhu | Op::Lwu => {
            format!("{}, {}({})", x(i.rd), n.i(i.imm), x(i.rs1))
        }
        Op::Sb | Op::Sh | Op::Sw | Op::Sd => format!("{}, {}({})", x(i.rs2), n.i(i.imm), x(i.rs1)),
        Op::Addi
        | Op::Slti
        | Op::Sltiu
        | Op::Xori
        | Op::Ori
        | Op::Andi
        | Op::Slli
        | Op::Srli
        | Op::Srai
        | Op::Addiw
        | Op::Slliw
        | Op::Srliw
        | Op::Sraiw => format!("{}, {}, {}", x(i.rd), x(i.rs1), n.i(i.imm)),
        Op::Add
        | Op::Sub
        | Op::Sll
        | Op::Slt
        | Op::Sltu
        | Op::Xor
        | Op::Srl
        | Op::Sra
        | Op::Or
        | Op::And
        | Op::Addw
        | Op::Subw
        | Op::Sllw
        | Op::Srlw
        | Op::Sraw
        | Op::Mul
        | Op::Mulh
        | Op::Mulhsu
        | Op::Mulhu
        | Op::Div
        | Op::Divu
        | Op::Rem
        | Op::Remu
        | Op::Mulw
        | Op::Divw
        | Op::Divuw
        | Op::Remw
        | Op::Remuw => format!("{}, {}, {}", x(i.rd), x(i.rs1), x(i.rs2)),
        Op::Fence => format!("{}, {}", fence_set(i.aux >> 4), fence_set(i.aux & 15)),
        Op::Csrrw | Op::Csrrs | Op::Csrrc => {
            format!("{}, {}, {}", x(i.rd), csr_name(i.aux), x(i.rs1))
        }
        Op::Csrrwi | Op::Csrrsi | Op::Csrrci => {
            format!("{}, {}, {}", x(i.rd), csr_name(i.aux), n.i(i.imm))
        }
        Op::Lr => format!("{}, ({})", x(i.rd), x(i.rs1)),
        Op::Sc
        | Op::Amoswap
        | Op::Amoadd
        | Op::Amoxor
        | Op::Amoand
        | Op::Amoor
        | Op::Amomin
        | Op::Amomax
        | Op::Amominu
        | Op::Amomaxu => format!("{}, {}, ({})", x(i.rd), x(i.rs2), x(i.rs1)),
        Op::Fl => format!("{}, {}({})", f(i.rd), n.i(i.imm), x(i.rs1)),
        Op::Fs => format!("{}, {}({})", f(i.rs2), n.i(i.imm), x(i.rs1)),
        Op::Fmadd | Op::Fmsub | Op::Fnmsub | Op::Fnmadd => {
            format!(
                "{}, {}, {}, {}{}",
                f(i.rd),
                f(i.rs1),
                f(i.rs2),
                f(i.rs3),
                rm()
            )
        }
        Op::Fadd | Op::Fsub | Op::Fmul | Op::Fdiv => {
            format!("{}, {}, {}{}", f(i.rd), f(i.rs1), f(i.rs2), rm())
        }
        Op::Fsqrt => format!("{}, {}{}", f(i.rd), f(i.rs1), rm()),
        Op::Fsgnj | Op::Fsgnjn | Op::Fsgnjx | Op::Fmin | Op::Fmax => {
            format!("{}, {}, {}", f(i.rd), f(i.rs1), f(i.rs2))
        }
        Op::FcvtToInt => format!("{}, {}{}", x(i.rd), f(i.rs1), rm()),
        Op::FcvtFromInt => {
            // fcvt.d.w / fcvt.d.wu are exact, so objdump omits the default rounding
            // mode.
            if i.wide && i.imm < 2 && i.rm == 0 {
                format!("{}, {}", f(i.rd), x(i.rs1))
            } else {
                format!("{}, {}{}", f(i.rd), x(i.rs1), rm())
            }
        }
        Op::FcvtFF => {
            if i.wide && i.rm == 0 {
                // fcvt.d.s is exact
                format!("{}, {}", f(i.rd), f(i.rs1))
            } else {
                format!("{}, {}{}", f(i.rd), f(i.rs1), rm())
            }
        }
        Op::FmvToInt | Op::Fclass => format!("{}, {}", x(i.rd), f(i.rs1)),
        Op::FmvFromInt => format!("{}, {}", f(i.rd), x(i.rs1)),
        Op::Feq | Op::Flt | Op::Fle => format!("{}, {}, {}", x(i.rd), f(i.rs1), f(i.rs2)),
    }
}

fn join(m: &str, ops: String) -> String {
    if ops.is_empty() {
        m.to_string()
    } else {
        format!("{m} {ops}")
    }
}

/// `llvm-objdump -M no-aliases` spelling.
fn format_noalias(i: &RvInsn, addr: u64) -> String {
    let n = Num(Style::NoAlias);
    let tgt = || format!("0x{:x}", addr.wrapping_add(i.imm as u64));
    match i.cop {
        COp::None => join(&base_mnemonic(i), base_operands(i, addr, Style::NoAlias)),
        COp::Unimp => "c.unimp".into(),
        COp::Addi4spn => format!("c.addi4spn {}, sp, {}", x(i.rd), n.i(i.imm)),
        COp::Fld => format!("c.fld {}, {}({})", f(i.rd), n.i(i.imm), x(i.rs1)),
        COp::Lw => format!("c.lw {}, {}({})", x(i.rd), n.i(i.imm), x(i.rs1)),
        COp::Ld => format!("c.ld {}, {}({})", x(i.rd), n.i(i.imm), x(i.rs1)),
        COp::Fsd => format!("c.fsd {}, {}({})", f(i.rs2), n.i(i.imm), x(i.rs1)),
        COp::Sw => format!("c.sw {}, {}({})", x(i.rs2), n.i(i.imm), x(i.rs1)),
        COp::Sd => format!("c.sd {}, {}({})", x(i.rs2), n.i(i.imm), x(i.rs1)),
        COp::Nop => {
            if i.imm == 0 {
                "c.nop".into()
            } else {
                format!("c.nop {}", n.i(i.imm))
            }
        }
        COp::Addi => format!("c.addi {}, {}", x(i.rd), n.i(i.imm)),
        COp::Addiw => format!("c.addiw {}, {}", x(i.rd), n.i(i.imm)),
        COp::Li => format!("c.li {}, {}", x(i.rd), n.i(i.imm)),
        COp::Addi16sp => format!("c.addi16sp sp, {}", n.i(i.imm)),
        COp::Lui => format!(
            "c.lui {}, 0x{:x}",
            x(i.rd),
            ((i.imm >> 12) as u64) & 0xfffff
        ),
        COp::Srli => format!("c.srli {}, {}", x(i.rd), n.i(i.imm)),
        COp::Srai => format!("c.srai {}, {}", x(i.rd), n.i(i.imm)),
        COp::Andi => format!("c.andi {}, {}", x(i.rd), n.i(i.imm)),
        COp::Sub => format!("c.sub {}, {}", x(i.rd), x(i.rs2)),
        COp::Xor => format!("c.xor {}, {}", x(i.rd), x(i.rs2)),
        COp::Or => format!("c.or {}, {}", x(i.rd), x(i.rs2)),
        COp::And => format!("c.and {}, {}", x(i.rd), x(i.rs2)),
        COp::Subw => format!("c.subw {}, {}", x(i.rd), x(i.rs2)),
        COp::Addw => format!("c.addw {}, {}", x(i.rd), x(i.rs2)),
        COp::J => format!("c.j {}", tgt()),
        COp::Beqz => format!("c.beqz {}, {}", x(i.rs1), tgt()),
        COp::Bnez => format!("c.bnez {}, {}", x(i.rs1), tgt()),
        COp::Slli => format!("c.slli {}, {}", x(i.rd), n.i(i.imm)),
        COp::Fldsp => format!("c.fldsp {}, {}(sp)", f(i.rd), n.i(i.imm)),
        COp::Lwsp => format!("c.lwsp {}, {}(sp)", x(i.rd), n.i(i.imm)),
        COp::Ldsp => format!("c.ldsp {}, {}(sp)", x(i.rd), n.i(i.imm)),
        COp::Jr => format!("c.jr {}", x(i.rs1)),
        COp::Mv => format!("c.mv {}, {}", x(i.rd), x(i.rs2)),
        COp::Ebreak => "c.ebreak".into(),
        COp::Jalr => format!("c.jalr {}", x(i.rs1)),
        COp::Add => format!("c.add {}, {}", x(i.rd), x(i.rs2)),
        COp::Fsdsp => format!("c.fsdsp {}, {}(sp)", f(i.rs2), n.i(i.imm)),
        COp::Swsp => format!("c.swsp {}, {}(sp)", x(i.rs2), n.i(i.imm)),
        COp::Sdsp => format!("c.sdsp {}, {}(sp)", x(i.rs2), n.i(i.imm)),
        COp::Lbu => format!("c.lbu {}, {}({})", x(i.rd), n.i(i.imm), x(i.rs1)),
        COp::Lhu => format!("c.lhu {}, {}({})", x(i.rd), n.i(i.imm), x(i.rs1)),
        COp::Lh => format!("c.lh {}, {}({})", x(i.rd), n.i(i.imm), x(i.rs1)),
        COp::Sb => format!("c.sb {}, {}({})", x(i.rs2), n.i(i.imm), x(i.rs1)),
        COp::Sh => format!("c.sh {}, {}({})", x(i.rs2), n.i(i.imm), x(i.rs1)),
        COp::Mul => format!("c.mul {}, {}", x(i.rd), x(i.rs2)),
        COp::ZextB => format!("c.zext.b {}", x(i.rd)),
        COp::SextB => format!("c.sext.b {}", x(i.rd)),
        COp::ZextH => format!("c.zext.h {}", x(i.rd)),
        COp::SextH => format!("c.sext.h {}", x(i.rd)),
        COp::ZextW => format!("c.zext.w {}", x(i.rd)),
        COp::Not => format!("c.not {}", x(i.rd)),
        COp::Mop => join(&base_mnemonic(i), base_operands(i, addr, Style::NoAlias)),
    }
}

/// Public spelling. Aliases applied (and only these):
/// `nop`, `li`, `mv`, `not`, `neg`, `negw`, `sext.w`, `seqz`, `snez`, `sltz`, `sgtz`,
/// `beqz`, `bnez`, `blez`, `bgez`, `bltz`, `bgtz`, `j`, `jal <target>` (rd = ra),
/// `jr`, `jalr <reg>` (rd = ra, offset 0), `ret`, `fmv.s/d/h`, `fneg.s/d/h`,
/// `fabs.s/d/h`, and the hints `pause`, `ntl.*`, `lpad` and `zext.w`.
fn format_alias(i: &RvInsn, addr: u64) -> String {
    let tgt = || format!("0x{:x}", addr.wrapping_add(i.imm as u64));
    let fsfx = i.fp_suffix();
    match i.op {
        Op::Addi if i.rd == 0 && i.rs1 == 0 && i.imm == 0 => "nop".into(),
        Op::Addi if i.rs1 == 0 && i.rd != 0 => format!("li {}, {}", x(i.rd), i.imm),
        Op::Addi if i.imm == 0 && i.rd != 0 && i.cop != COp::Addi4spn => {
            format!("mv {}, {}", x(i.rd), x(i.rs1))
        }
        Op::Add if i.cop == COp::Mv => format!("mv {}, {}", x(i.rd), x(i.rs2)),
        Op::Xori if i.imm == -1 => format!("not {}, {}", x(i.rd), x(i.rs1)),
        Op::Sub if i.rs1 == 0 => format!("neg {}, {}", x(i.rd), x(i.rs2)),
        Op::Subw if i.rs1 == 0 => format!("negw {}, {}", x(i.rd), x(i.rs2)),
        Op::Addiw if i.imm == 0 => format!("sext.w {}, {}", x(i.rd), x(i.rs1)),
        Op::Sltiu if i.imm == 1 => format!("seqz {}, {}", x(i.rd), x(i.rs1)),
        Op::Sltu if i.rs1 == 0 => format!("snez {}, {}", x(i.rd), x(i.rs2)),
        Op::Slt if i.rs2 == 0 => format!("sltz {}, {}", x(i.rd), x(i.rs1)),
        Op::Slt if i.rs1 == 0 => format!("sgtz {}, {}", x(i.rd), x(i.rs2)),
        Op::Beq if i.rs2 == 0 => format!("beqz {}, {}", x(i.rs1), tgt()),
        Op::Bne if i.rs2 == 0 => format!("bnez {}, {}", x(i.rs1), tgt()),
        Op::Bge if i.rs1 == 0 => format!("blez {}, {}", x(i.rs2), tgt()),
        Op::Bge if i.rs2 == 0 => format!("bgez {}, {}", x(i.rs1), tgt()),
        Op::Blt if i.rs2 == 0 => format!("bltz {}, {}", x(i.rs1), tgt()),
        Op::Blt if i.rs1 == 0 => format!("bgtz {}, {}", x(i.rs2), tgt()),
        Op::Jal if i.rd == 0 => format!("j {}", tgt()),
        Op::Jal if i.rd == 1 => format!("jal {}", tgt()),
        Op::Jalr if i.rd == 0 && i.rs1 == 1 && i.imm == 0 => "ret".into(),
        Op::Jalr if i.rd == 0 && i.imm == 0 => format!("jr {}", x(i.rs1)),
        Op::Jalr if i.rd == 1 && i.imm == 0 => format!("jalr {}", x(i.rs1)),
        Op::Fsgnj if i.rs1 == i.rs2 => format!("fmv.{fsfx} {}, {}", f(i.rd), f(i.rs1)),
        Op::Fsgnjn if i.rs1 == i.rs2 => format!("fneg.{fsfx} {}, {}", f(i.rd), f(i.rs1)),
        Op::Fsgnjx if i.rs1 == i.rs2 => format!("fabs.{fsfx} {}, {}", f(i.rd), f(i.rs1)),
        // Hints that are instructions of the base set with nothing to do.
        Op::Fence if i.aux == 0x10 => "pause".into(),
        // Where an indirect jump may land (Zicfilp), with the label it must carry.
        Op::Auipc if i.rd == 0 => format!("lpad {}", ((i.imm >> 12) as u64) & 0xfffff),
        Op::Add if i.rd == 0 && i.rs1 == 0 && (2..=5).contains(&i.rs2) => {
            ["ntl.p1", "ntl.pall", "ntl.s1", "ntl.all"][i.rs2 as usize - 2].into()
        }
        Op::Ext(crate::rvx::XOp::AddUw) if i.rs2 == 0 => {
            format!("zext.w {}, {}", x(i.rd), x(i.rs1))
        }
        _ => join(&base_mnemonic(i), base_operands(i, addr, Style::Alias)),
    }
}

pub fn format(i: &RvInsn, addr: u64, style: Style) -> String {
    if i.op == Op::Vector {
        // One spelling: the vector instructions have no aliases here.
        return match crate::rvv::decode(i.raw) {
            Some(v) => crate::rvv::format(&v, style == Style::NoAlias),
            None => "<unknown>".to_string(),
        };
    }
    match style {
        Style::Alias => format_alias(i, addr),
        Style::NoAlias => format_noalias(i, addr),
    }
}
