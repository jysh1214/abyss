//! The scalar extensions the RVA23 profile adds to RV64GC: decoding and text.
//!
//! Zba, Zbb, Zbs (bit manipulation), Zicond, Zcb (more compressed forms), Zfa and
//! Zfhmin (floating point), Zicbom / Zicboz / Zicbop (cache blocks), Zawrs, Zimop and
//! Zcmop (may-be-operations, with the shadow-stack names they have under Zicfiss).
//! The fields live in [`RvInsn`] like those of the base instructions; [`XOp`] says which
//! instruction it is.

use crate::rv::{COp, Op, RvInsn, Style, FNAMES, XNAMES};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XOp {
    // Zba
    AddUw,
    /// `sh1add`, `sh2add`, `sh3add`: `imm` is the shift.
    ShAdd,
    ShAddUw,
    SlliUw,
    // Zbb
    Andn,
    Orn,
    Xnor,
    Clz,
    Ctz,
    Cpop,
    Clzw,
    Ctzw,
    Cpopw,
    Max,
    Maxu,
    Min,
    Minu,
    SextB,
    SextH,
    ZextH,
    Rol,
    Ror,
    Rori,
    Rolw,
    Rorw,
    Roriw,
    OrcB,
    Rev8,
    // Zbs
    Bclr,
    Bclri,
    Bext,
    Bexti,
    Binv,
    Binvi,
    Bset,
    Bseti,
    // Zicond
    CzeroEqz,
    CzeroNez,
    // Zicbom, Zicboz, Zicbop
    CboInval,
    CboClean,
    CboFlush,
    CboZero,
    PrefetchI,
    PrefetchR,
    PrefetchW,
    // Zawrs
    WrsNto,
    WrsSto,
    // Zimop, Zcmop: `imm` is the number of the operation
    MopR,
    MopRr,
    CMop,
    // The may-be-operations Zicfiss gives a meaning
    Sspush,
    Sspopchk,
    Ssrdp,
    // Zfa: `wide` selects .d; `imm` of `Fli` is the index of the constant
    Fli,
    Fminm,
    Fmaxm,
    Fround,
    Froundnx,
    FcvtmodWD,
    Fleq,
    Fltq,
    // Zfhmin
    Flh,
    Fsh,
    FmvXH,
    FmvHX,
    /// `fcvt.s.h` / `fcvt.d.h` (`wide`)
    FcvtFromH,
    /// `fcvt.h.s` / `fcvt.h.d` (`wide`)
    FcvtToH,
    // Privileged: what a kernel or firmware uses
    Sret,
    Mret,
    Dret,
    Wfi,
    SfenceVma,
}

impl XOp {
    /// Returns from a trap: control does not go on to the next instruction.
    pub fn leaves(self) -> bool {
        matches!(self, XOp::Sret | XOp::Mret | XOp::Dret)
    }
}

/// The constants `fli` loads, as the assembler writes them. `min` is the smallest
/// positive normal number of the type.
pub const FLI_TEXT: [&str; 32] = [
    "-1.0",
    "min",
    "1.52587890625e-05",
    "3.0517578125e-05",
    "0.00390625",
    "0.0078125",
    "0.0625",
    "0.125",
    "0.25",
    "0.3125",
    "0.375",
    "0.4375",
    "0.5",
    "0.625",
    "0.75",
    "0.875",
    "1.0",
    "1.25",
    "1.5",
    "1.75",
    "2.0",
    "2.5",
    "3.0",
    "4.0",
    "8.0",
    "16.0",
    "128.0",
    "256.0",
    "32768.0",
    "65536.0",
    "inf",
    "nan",
];

/// Value of `fli` constant `index` as a double (`min` and `nan` aside, all of them are
/// exact in single precision too).
pub fn fli_value(index: usize, double: bool) -> f64 {
    match index {
        0 => -1.0,
        1 => {
            if double {
                f64::MIN_POSITIVE
            } else {
                f32::MIN_POSITIVE as f64
            }
        }
        2 => 1.0 / 65536.0,
        3 => 1.0 / 32768.0,
        4 => 1.0 / 256.0,
        5 => 1.0 / 128.0,
        30 => f64::INFINITY,
        31 => f64::NAN,
        n => FLI_TEXT[n & 31].parse().unwrap_or(0.0),
    }
}

fn ext(w: u32, len: u8, op: XOp) -> RvInsn {
    RvInsn {
        op: Op::Ext(op),
        cop: COp::None,
        len,
        rd: ((w >> 7) & 31) as u8,
        rs1: ((w >> 15) & 31) as u8,
        rs2: ((w >> 20) & 31) as u8,
        rs3: 0,
        imm: 0,
        rm: 0,
        aux: 0,
        wide: false,
        raw: w,
    }
}

fn valid_rm(rm: u32) -> bool {
    rm <= 4 || rm == 7
}

pub fn decode32(w: u32) -> Option<RvInsn> {
    use XOp::*;
    let opc = w & 0x7f;
    let rd = (w >> 7) & 31;
    let f3 = (w >> 12) & 7;
    let rs1 = (w >> 15) & 31;
    let rs2 = (w >> 20) & 31;
    let f7 = w >> 25;
    let imm12 = w >> 20;
    let imm_i = ((w as i32) >> 20) as i64;
    let mut i = ext(w, 4, AddUw);
    let op = match opc {
        0x33 => match (f7, f3) {
            (0x10, 2 | 4 | 6) => {
                i.imm = (f3 / 2) as i64;
                ShAdd
            }
            (0x20, 7) => Andn,
            (0x20, 6) => Orn,
            (0x20, 4) => Xnor,
            (0x05, 4) => Min,
            (0x05, 5) => Minu,
            (0x05, 6) => Max,
            (0x05, 7) => Maxu,
            (0x30, 1) => Rol,
            (0x30, 5) => Ror,
            (0x24, 1) => Bclr,
            (0x24, 5) => Bext,
            (0x34, 1) => Binv,
            (0x14, 1) => Bset,
            (0x07, 5) => CzeroEqz,
            (0x07, 7) => CzeroNez,
            _ => return None,
        },
        0x3b => match (f7, f3) {
            (0x04, 0) => AddUw,
            (0x04, 4) if rs2 == 0 => ZextH,
            (0x10, 2 | 4 | 6) => {
                i.imm = (f3 / 2) as i64;
                ShAddUw
            }
            (0x30, 1) => Rolw,
            (0x30, 5) => Rorw,
            _ => return None,
        },
        0x13 => {
            i.rs2 = 0;
            let shamt = ((w >> 20) & 0x3f) as i64;
            match (f3, w >> 26) {
                (1, 0x18) => match imm12 & 0x3f {
                    0 => Clz,
                    1 => Ctz,
                    2 => Cpop,
                    4 => SextB,
                    5 => SextH,
                    _ => return None,
                },
                (1, 0x12) => {
                    i.imm = shamt;
                    Bclri
                }
                (1, 0x1a) => {
                    i.imm = shamt;
                    Binvi
                }
                (1, 0x0a) => {
                    i.imm = shamt;
                    Bseti
                }
                (5, 0x12) => {
                    i.imm = shamt;
                    Bexti
                }
                (5, 0x18) => {
                    i.imm = shamt;
                    Rori
                }
                (5, _) if imm12 == 0x287 => OrcB,
                (5, _) if imm12 == 0x6b8 => Rev8,
                // ori into the zero register with one of three low immediates: a hint
                // to prefetch.
                (6, _) if rd == 0 && matches!(rs2, 0 | 1 | 3) => {
                    i.imm = imm_i & !31;
                    match rs2 {
                        0 => PrefetchI,
                        1 => PrefetchR,
                        _ => PrefetchW,
                    }
                }
                _ => return None,
            }
        }
        0x1b => {
            i.rs2 = 0;
            match (f3, f7) {
                (1, 0x30) => match rs2 {
                    0 => Clzw,
                    1 => Ctzw,
                    2 => Cpopw,
                    _ => return None,
                },
                (1, 0x04 | 0x05) => {
                    i.imm = ((w >> 20) & 0x3f) as i64;
                    SlliUw
                }
                (5, 0x30) => {
                    i.imm = rs2 as i64;
                    Roriw
                }
                _ => return None,
            }
        }
        0x0f => {
            if f3 != 2 || rd != 0 {
                return None;
            }
            i.rs2 = 0;
            match imm12 {
                0 => CboInval,
                1 => CboClean,
                2 => CboFlush,
                4 => CboZero,
                _ => return None,
            }
        }
        0x73 => match f3 {
            0 => {
                i.rd = 0;
                i.rs1 = 0;
                i.rs2 = 0;
                match w {
                    0x00d0_0073 => WrsNto,
                    0x01d0_0073 => WrsSto,
                    0x1020_0073 => Sret,
                    0x3020_0073 => Mret,
                    0x7b20_0073 => Dret,
                    0x1050_0073 => Wfi,
                    _ if f7 == 0x09 && rd == 0 => {
                        i.rs1 = rs1 as u8;
                        i.rs2 = rs2 as u8;
                        SfenceVma
                    }
                    _ => return None,
                }
            }
            4 => {
                // 1-00--0111-- for one source register, 1-00--1 for two.
                if w >> 31 != 1 || (w >> 28) & 3 != 0 {
                    return None;
                }
                let hi = (w >> 30) & 1;
                let mid = (w >> 26) & 3;
                // Two of them are the shadow-stack instructions of Zicfiss when their
                // registers fit; llvm-objdump knows the other register choices that
                // extension leaves open as nothing, and so do we.
                if (w >> 25) & 1 == 1 {
                    i.imm = ((hi << 2) | mid) as i64;
                    if i.imm == 7 && rd == 0 && rs1 == 0 {
                        if !matches!(rs2, 1 | 5) {
                            return None;
                        }
                        Sspush
                    } else {
                        MopRr
                    }
                } else if (w >> 22) & 15 == 7 {
                    i.imm = ((hi << 4) | (mid << 2) | (rs2 & 3)) as i64;
                    i.rs2 = 0;
                    if i.imm == 28 && rd == 0 {
                        if !matches!(rs1, 1 | 5) {
                            return None;
                        }
                        Sspopchk
                    } else if i.imm == 28 && rs1 == 0 {
                        Ssrdp
                    } else {
                        MopR
                    }
                } else {
                    return None;
                }
            }
            _ => return None,
        },
        0x07 | 0x27 if f3 == 1 => {
            if opc == 0x07 {
                i.imm = imm_i;
                i.rs2 = 0;
                Flh
            } else {
                i.imm = ((((w as i32) >> 25) << 5) | ((w >> 7) & 31) as i32) as i64;
                i.rd = 0;
                Fsh
            }
        }
        0x53 => {
            i.rm = f3 as u8;
            let fmt = f7 & 3;
            i.wide = fmt == 1;
            match (f7 >> 2, fmt) {
                (0x1e, 0 | 1) if rs2 == 1 && f3 == 0 => {
                    i.imm = rs1 as i64;
                    i.rs1 = 0;
                    i.rs2 = 0;
                    Fli
                }
                (0x05, 0 | 1) if f3 == 2 => Fminm,
                (0x05, 0 | 1) if f3 == 3 => Fmaxm,
                (0x08, 0 | 1) if matches!(rs2, 4 | 5) && valid_rm(f3) => {
                    i.rs2 = 0;
                    if rs2 == 4 {
                        Fround
                    } else {
                        Froundnx
                    }
                }
                (0x18, 1) if rs2 == 8 && f3 == 1 => {
                    i.rs2 = 0;
                    FcvtmodWD
                }
                (0x14, 0 | 1) if f3 == 4 => Fleq,
                (0x14, 0 | 1) if f3 == 5 => Fltq,
                // Half precision: moves and conversions to and from it.
                (0x1c, 2) if rs2 == 0 && f3 == 0 => {
                    i.rs2 = 0;
                    FmvXH
                }
                (0x1e, 2) if rs2 == 0 && f3 == 0 => {
                    i.rs2 = 0;
                    FmvHX
                }
                (0x08, 0 | 1) if rs2 == 2 && valid_rm(f3) => {
                    i.rs2 = 0;
                    FcvtFromH
                }
                (0x08, 2) if rs2 <= 1 && valid_rm(f3) => {
                    i.wide = rs2 == 1;
                    i.rs2 = 0;
                    FcvtToH
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    i.op = Op::Ext(op);
    Some(i)
}

/// The compressed forms Zcb and Zcmop add. Those that stand for a base instruction
/// decode as that instruction, like the other compressed forms.
pub fn decode16(w16: u16) -> Option<RvInsn> {
    let w = w16 as u32;
    let b = |n: u32| (w >> n) & 1;
    let rdp = (((w >> 2) & 7) + 8) as u8;
    let rs1p = (((w >> 7) & 7) + 8) as u8;
    let mut i = ext(w, 2, XOp::SextB);
    i.rd = 0;
    i.rs1 = 0;
    i.rs2 = 0;
    match (w & 3, (w >> 10) & 0x3f) {
        // Byte and halfword loads and stores with a tiny offset.
        (0, 0x20) => {
            i.op = Op::Lbu;
            i.cop = COp::Lbu;
            i.rd = rdp;
            i.rs1 = rs1p;
            i.imm = ((b(5) << 1) | b(6)) as i64;
        }
        (0, 0x21) => {
            (i.op, i.cop) = if b(6) == 0 {
                (Op::Lhu, COp::Lhu)
            } else {
                (Op::Lh, COp::Lh)
            };
            i.rd = rdp;
            i.rs1 = rs1p;
            i.imm = (b(5) << 1) as i64;
        }
        (0, 0x22) => {
            i.op = Op::Sb;
            i.cop = COp::Sb;
            i.rs2 = rdp;
            i.rs1 = rs1p;
            i.imm = ((b(5) << 1) | b(6)) as i64;
        }
        (0, 0x23) => {
            if b(6) != 0 {
                return None;
            }
            i.op = Op::Sh;
            i.cop = COp::Sh;
            i.rs2 = rdp;
            i.rs1 = rs1p;
            i.imm = (b(5) << 1) as i64;
        }
        (1, 0x27) => {
            i.rd = rs1p;
            i.rs1 = rs1p;
            match (w >> 5) & 3 {
                2 => {
                    i.op = Op::Mul;
                    i.cop = COp::Mul;
                    i.rs2 = rdp;
                }
                3 => match (w >> 2) & 7 {
                    0 => {
                        i.op = Op::Andi;
                        i.cop = COp::ZextB;
                        i.imm = 255;
                    }
                    1 => {
                        i.op = Op::Ext(XOp::SextB);
                        i.cop = COp::SextB;
                    }
                    2 => {
                        i.op = Op::Ext(XOp::ZextH);
                        i.cop = COp::ZextH;
                    }
                    3 => {
                        i.op = Op::Ext(XOp::SextH);
                        i.cop = COp::SextH;
                    }
                    4 => {
                        // add.uw rd, rd, zero
                        i.op = Op::Ext(XOp::AddUw);
                        i.cop = COp::ZextW;
                    }
                    5 => {
                        i.op = Op::Xori;
                        i.cop = COp::Not;
                        i.imm = -1;
                    }
                    _ => return None,
                },
                _ => return None,
            }
        }
        // c.lui of nothing into an odd register below 16: a may-be-operation.
        (1, 0x18 | 0x19) if (w >> 2) & 31 == 0 && b(12) == 0 && b(11) == 0 && b(7) == 1 => {
            i.imm = ((w >> 7) & 31) as i64;
            i.op = Op::Ext(XOp::CMop);
            i.cop = COp::Mop;
        }
        _ => return None,
    }
    Some(i)
}

fn x(r: u8) -> &'static str {
    XNAMES[(r & 31) as usize]
}
fn f(r: u8) -> &'static str {
    FNAMES[(r & 31) as usize]
}

pub fn mnemonic(i: &RvInsn, op: XOp) -> String {
    use XOp::*;
    let fp = |s: &str| format!("{s}.{}", if i.wide { "d" } else { "s" });
    match op {
        AddUw => "add.uw".into(),
        ShAdd => format!("sh{}add", i.imm),
        ShAddUw => format!("sh{}add.uw", i.imm),
        SlliUw => "slli.uw".into(),
        Andn => "andn".into(),
        Orn => "orn".into(),
        Xnor => "xnor".into(),
        Clz => "clz".into(),
        Ctz => "ctz".into(),
        Cpop => "cpop".into(),
        Clzw => "clzw".into(),
        Ctzw => "ctzw".into(),
        Cpopw => "cpopw".into(),
        Max => "max".into(),
        Maxu => "maxu".into(),
        Min => "min".into(),
        Minu => "minu".into(),
        SextB => "sext.b".into(),
        SextH => "sext.h".into(),
        ZextH => "zext.h".into(),
        Rol => "rol".into(),
        Ror => "ror".into(),
        Rori => "rori".into(),
        Rolw => "rolw".into(),
        Rorw => "rorw".into(),
        Roriw => "roriw".into(),
        OrcB => "orc.b".into(),
        Rev8 => "rev8".into(),
        Bclr => "bclr".into(),
        Bclri => "bclri".into(),
        Bext => "bext".into(),
        Bexti => "bexti".into(),
        Binv => "binv".into(),
        Binvi => "binvi".into(),
        Bset => "bset".into(),
        Bseti => "bseti".into(),
        CzeroEqz => "czero.eqz".into(),
        CzeroNez => "czero.nez".into(),
        CboInval => "cbo.inval".into(),
        CboClean => "cbo.clean".into(),
        CboFlush => "cbo.flush".into(),
        CboZero => "cbo.zero".into(),
        PrefetchI => "prefetch.i".into(),
        PrefetchR => "prefetch.r".into(),
        PrefetchW => "prefetch.w".into(),
        WrsNto => "wrs.nto".into(),
        WrsSto => "wrs.sto".into(),
        MopR => format!("mop.r.{}", i.imm),
        MopRr => format!("mop.rr.{}", i.imm),
        CMop => match i.imm {
            1 => "c.sspush".into(),
            5 => "c.sspopchk".into(),
            n => format!("c.mop.{n}"),
        },
        Sspush => "sspush".into(),
        Sspopchk => "sspopchk".into(),
        Ssrdp => "ssrdp".into(),
        Fli => fp("fli"),
        Fminm => fp("fminm"),
        Fmaxm => fp("fmaxm"),
        Fround => fp("fround"),
        Froundnx => fp("froundnx"),
        FcvtmodWD => "fcvtmod.w.d".into(),
        Fleq => fp("fleq"),
        Fltq => fp("fltq"),
        Flh => "flh".into(),
        Fsh => "fsh".into(),
        FmvXH => "fmv.x.h".into(),
        FmvHX => "fmv.h.x".into(),
        FcvtFromH => format!("fcvt.{}.h", if i.wide { "d" } else { "s" }),
        FcvtToH => format!("fcvt.h.{}", if i.wide { "d" } else { "s" }),
        Sret => "sret".into(),
        Mret => "mret".into(),
        Dret => "dret".into(),
        Wfi => "wfi".into(),
        SfenceVma => "sfence.vma".into(),
    }
}

pub fn operands(i: &RvInsn, op: XOp, st: Style) -> String {
    use XOp::*;
    let num = |v: i64| -> String {
        match st {
            Style::Alias => v.to_string(),
            Style::NoAlias if v < 0 => format!("-0x{:x}", v.unsigned_abs()),
            Style::NoAlias => format!("0x{v:x}"),
        }
    };
    let rm_names = ["rne", "rtz", "rdn", "rup", "rmm", "?", "?", "dyn"];
    let rm = rm_names[(i.rm & 7) as usize];
    match op {
        AddUw | ShAdd | ShAddUw | Andn | Orn | Xnor | Max | Maxu | Min | Minu | Rol | Ror
        | Rolw | Rorw | Bclr | Bext | Binv | Bset | CzeroEqz | CzeroNez | MopRr => {
            format!("{}, {}, {}", x(i.rd), x(i.rs1), x(i.rs2))
        }
        SlliUw | Rori | Roriw | Bclri | Bexti | Binvi | Bseti => {
            format!("{}, {}, {}", x(i.rd), x(i.rs1), num(i.imm))
        }
        Clz | Ctz | Cpop | Clzw | Ctzw | Cpopw | SextB | SextH | ZextH | OrcB | Rev8 | MopR => {
            format!("{}, {}", x(i.rd), x(i.rs1))
        }
        CboInval | CboClean | CboFlush | CboZero => format!("({})", x(i.rs1)),
        PrefetchI | PrefetchR | PrefetchW => format!("{}({})", num(i.imm), x(i.rs1)),
        WrsNto | WrsSto | Sret | Mret | Dret | Wfi => String::new(),
        SfenceVma => format!("{}, {}", x(i.rs1), x(i.rs2)),
        CMop => match i.imm {
            1 | 5 => x(i.imm as u8).to_string(),
            _ => String::new(),
        },
        Sspush => x(i.rs2).to_string(),
        Sspopchk => x(i.rs1).to_string(),
        Ssrdp => x(i.rd).to_string(),
        Fli => format!("{}, {}", f(i.rd), FLI_TEXT[(i.imm & 31) as usize]),
        Fminm | Fmaxm => format!("{}, {}, {}", f(i.rd), f(i.rs1), f(i.rs2)),
        Fround | Froundnx => format!("{}, {}, {rm}", f(i.rd), f(i.rs1)),
        FcvtmodWD => format!("{}, {}, {rm}", x(i.rd), f(i.rs1)),
        Fleq | Fltq => format!("{}, {}, {}", x(i.rd), f(i.rs1), f(i.rs2)),
        Flh => format!("{}, {}({})", f(i.rd), num(i.imm), x(i.rs1)),
        Fsh => format!("{}, {}({})", f(i.rs2), num(i.imm), x(i.rs1)),
        FmvXH => format!("{}, {}", x(i.rd), f(i.rs1)),
        FmvHX => format!("{}, {}", f(i.rd), x(i.rs1)),
        // Widening is exact: the rounding mode is written only when it is not the
        // default.
        FcvtFromH if i.rm == 0 => format!("{}, {}", f(i.rd), f(i.rs1)),
        FcvtFromH | FcvtToH => format!("{}, {}, {rm}", f(i.rd), f(i.rs1)),
    }
}
