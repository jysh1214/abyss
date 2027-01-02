//! RISC-V vector extension (V 1.0, and the bit manipulation of Zvbb): decoding and
//! text. Also what the RVA23 profile leaves optional on vectors: carry-less
//! multiplication (Zvbc), the conversions and the multiply-add of the other sixteen-bit
//! float format (Zvfbfmin, Zvfbfwma), and vector cryptography (Zvkned, Zvknha/b, Zvkg,
//! Zvksed, Zvksh: what Zvkng and Zvksg are made of).
//!
//! One description serves both the printer and the lifter: the mnemonic as
//! `llvm-objdump` spells it, where the result goes, and the operands in the order the
//! assembler writes them.

use crate::rv::{FNAMES, XNAMES};

/// One operand of a vector instruction, in assembler order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VArg {
    /// Vector register.
    V(u8),
    /// Integer register.
    X(u8),
    /// Floating-point register.
    F(u8),
    /// Immediate, printed as a signed decimal.
    Imm(i64),
    /// Memory at the address in an integer register: `(a0)`.
    Mem(u8),
    /// The mask `v0.t` of a masked instruction.
    Mask,
    /// The type setting of `vsetvli` / `vsetivli` (the `zimm` field).
    VType(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VKind {
    /// `vsetvli`, `vsetivli`, `vsetvl`: sets `vl` (and the element type).
    Config,
    Load,
    Store,
    Arith,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VInsn {
    pub name: String,
    pub kind: VKind,
    /// Where the result goes: `V`, `X` or `F`; `None` for stores.
    pub dst: Option<VArg>,
    /// Operands after the destination.
    pub args: Vec<VArg>,
    /// The destination is an operand too (multiply-add, slide up).
    pub reads_dst: bool,
    /// The result depends on `vl` (not so for moves of one element or a whole register).
    pub uses_vl: bool,
    /// A load that stops at the first element it cannot read and shortens `vl`.
    pub sets_vl: bool,
}

impl VInsn {
    fn new(name: impl Into<String>, kind: VKind, dst: Option<VArg>, args: Vec<VArg>) -> VInsn {
        VInsn {
            name: name.into(),
            kind,
            dst,
            args,
            reads_dst: false,
            uses_vl: true,
            sets_vl: false,
        }
    }
    pub fn masked(&self) -> bool {
        self.args.contains(&VArg::Mask)
    }
}

/// The opcodes the vector extension lives in: OP-V, OP-VE (cryptography), and the
/// float load / store opcodes with a vector width.
pub fn is_vector_word(w: u32) -> bool {
    match w & 0x7f {
        0x57 | 0x77 => true,
        0x07 | 0x27 => matches!((w >> 12) & 7, 0 | 5 | 6 | 7),
        _ => false,
    }
}

/// The control register an instruction rounds by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rounding {
    /// `vxrm`: averaging additions, scaling shifts, narrowing with saturation.
    Fixed,
    /// `frm`: floating-point arithmetic and the conversions that can be inexact.
    Float,
}

/// Names of the fixed-point rounding modes, by the value of `vxrm`.
pub const VXRM_NAMES: [&str; 4] = ["rnu", "rne", "rdn", "rod"];
/// Names of the floating-point rounding modes, by the value of `frm`.
pub const FRM_NAMES: [&str; 5] = ["rne", "rtz", "rdn", "rup", "rmm"];

/// Which rounding mode the vector instruction called `name` (as the assembler or the
/// decompiler spells it: `vaaddu.vv`, `vaaddu_vv_m`) depends on, if any.
pub fn rounding(name: &str) -> Option<Rounding> {
    let stem = name.split(['.', '_']).next().unwrap_or(name);
    if matches!(stem, "vaaddu" | "vaadd" | "vasubu" | "vasub" | "vsmul" | "vssrl" | "vssra" | "vnclipu" | "vnclip") {
        return Some(Rounding::Fixed);
    }
    let float = match stem {
        "vfadd" | "vfsub" | "vfrsub" | "vfmul" | "vfdiv" | "vfrdiv" | "vfsqrt" | "vfrec7" | "vfmadd" | "vfnmadd"
        | "vfmsub" | "vfnmsub" | "vfmacc" | "vfnmacc" | "vfmsac" | "vfnmsac" | "vfwadd" | "vfwsub" | "vfwmul"
        | "vfwmacc" | "vfwnmacc" | "vfwmsac" | "vfwnmsac" | "vfwmaccbf16" | "vfredosum" | "vfredusum"
        | "vfwredosum" | "vfwredusum" | "vfncvtbf16" => true,
        // Conversions: not those that name their own rounding, nor the exact ones
        // (an integer or a float made twice as wide).
        "vfcvt" | "vfncvt" => !name.contains("rtz") && !name.contains("rod"),
        "vfwcvt" => !name.contains("rtz") && (name.contains(".x") || name.contains("_x")) && !name.contains("f.x") && !name.contains("f_x"),
        _ => false,
    };
    float.then_some(Rounding::Float)
}

/// Text of a `vtype` immediate: `e8, m1, ta, ma`. `None` for reserved settings.
pub fn vtype_text(zimm: u16) -> Option<String> {
    if zimm >> 9 != 0 {
        return None;
    }
    // Bit 8 selects the alternative element format, which 8 and 16 bit elements have.
    let alt = if zimm & 0x100 != 0 { "alt" } else { "" };
    if zimm & 0x100 != 0 && (zimm >> 3) & 7 > 1 {
        return None;
    }
    let lmul = match zimm & 7 {
        0 => "m1",
        1 => "m2",
        2 => "m4",
        3 => "m8",
        5 => "mf8",
        6 => "mf4",
        7 => "mf2",
        _ => return None,
    };
    let sew = match (zimm >> 3) & 7 {
        0 => "e8",
        1 => "e16",
        2 => "e32",
        3 => "e64",
        _ => return None,
    };
    let ta = if zimm & 0x40 != 0 { "ta" } else { "tu" };
    let ma = if zimm & 0x80 != 0 { "ma" } else { "mu" };
    Some(format!("{sew}{alt}, {lmul}, {ta}, {ma}"))
}

/// Does this type setting keep elements of the destination (tail or masked-off
/// elements undisturbed)?
pub fn vtype_keeps(zimm: u16) -> bool {
    zimm & 0xc0 != 0xc0
}

/// How many registers a group is that is `2^exp` registers long (a fraction of a
/// register is one).
fn registers(exp: i32) -> u8 {
    1 << exp.clamp(0, 3)
}

/// How many registers the vector operands of an instruction cover.
pub struct Sizes {
    /// The destination; 0 when it is no vector register.
    pub dst: u8,
    /// Every argument; 0 for what is no vector register.
    pub args: Vec<u8>,
    /// Fields of a segment load or store: its data operand is that many groups in a
    /// row.
    pub fields: u8,
}

/// How many registers each vector operand of `v` covers under the type setting
/// `vtype`. A register group (LMUL above 1) is named by its first register.
pub fn group_sizes(v: &VInsn, vtype: u16) -> Sizes {
    // LMUL and SEW as powers of two.
    let l: i32 = match vtype & 7 {
        n @ 0..=3 => n as i32,
        5 => -3,
        6 => -2,
        7 => -1,
        _ => 0,
    };
    let sew: i32 = 3 + ((vtype >> 3) & 3) as i32;
    let name = v.name.as_str();
    let (stem, sfx) = name.split_once('.').unwrap_or((name, ""));
    let base = registers(l);
    let mut dst = match v.dst {
        Some(VArg::V(_)) => base,
        _ => 0,
    };
    let mut args: Vec<u8> = v
        .args
        .iter()
        .map(|a| match a {
            VArg::V(_) => base,
            VArg::Mask => 1,
            _ => 0,
        })
        .collect();
    // Positions of the vector register arguments.
    let vecs: Vec<usize> = (0..v.args.len())
        .filter(|&k| matches!(v.args[k], VArg::V(_)))
        .collect();
    let mut segments = 1;
    match v.kind {
        VKind::Config => {}
        VKind::Load | VKind::Store => {
            // The element width is in the name: vle32.v, vluxei16.v, vlseg3e8ff.v.
            let digits = |from: usize| -> i32 {
                let n: String = name[from..].chars().take_while(|c| c.is_ascii_digit()).collect();
                n.parse().unwrap_or(8)
            };
            let indexed = name.contains("xei") || name.contains("xseg");
            let eew = match name.rfind('e') {
                Some(p) if name[p + 1..].starts_with('i') => digits(p + 2),
                Some(p) => digits(p + 1),
                None => 8,
            };
            let by_width = registers(l + eew.trailing_zeros() as i32 - sew);
            let fields = match name.find("seg") {
                Some(p) => digits(p + 3) as u8,
                None => 1,
            };
            let whole = name.starts_with("vl") && name.contains("re") || name.ends_with("r.v");
            let data = if whole {
                digits(2) as u8
            } else if name == "vlm.v" || name == "vsm.v" {
                1
            } else if indexed {
                base * fields
            } else {
                by_width * fields
            };
            if data > 8 {
                // More than eight registers: no valid instruction. One group.
                return Sizes {
                    dst,
                    args,
                    fields: 1,
                };
            }
            if !whole {
                segments = fields;
            }
            if v.kind == VKind::Load {
                dst = data;
                for &k in &vecs {
                    args[k] = by_width;
                }
            } else {
                for (n, &k) in vecs.iter().enumerate() {
                    args[k] = if n == 0 { data } else { by_width };
                }
            }
        }
        VKind::Arith => {
            let narrows =
                matches!(stem, "vnsrl" | "vnsra" | "vnclip" | "vnclipu" | "vfncvt" | "vfncvtbf16");
            let widens = stem.starts_with("vw") || stem.starts_with("vfw");
            let cipher = stem.starts_with("vaes") || stem.starts_with("vsm4");
            if sfx == "vs" && cipher {
                // One group of elements (a round key) for every group of the
                // destination: it is in one register.
                if let Some(&k) = vecs.first() {
                    args[k] = 1;
                }
            } else if sfx == "vs" {
                // A reduction: the result and the start value are one element.
                dst = 1;
                if let Some(&k) = vecs.get(1) {
                    args[k] = 1;
                }
            } else if widens {
                dst = registers(l + 1);
                if sfx.starts_with('w') {
                    if let Some(&k) = vecs.first() {
                        args[k] = registers(l + 1);
                    }
                }
            } else if narrows {
                if let Some(&k) = vecs.first() {
                    args[k] = registers(l + 1);
                }
            } else if matches!(stem, "vzext" | "vsext") {
                let by = match sfx {
                    "vf8" => 3,
                    "vf4" => 2,
                    _ => 1,
                };
                if let Some(&k) = vecs.first() {
                    args[k] = registers(l - by);
                }
            } else if matches!(name, "vmv.x.s" | "vfmv.f.s") {
                if let Some(&k) = vecs.first() {
                    args[k] = 1;
                }
            } else if matches!(name, "vmv.s.x" | "vfmv.s.f") {
                dst = 1;
            } else if sfx == "mm" || matches!(name, "vmsbf.m" | "vmsif.m" | "vmsof.m") {
                // Masks: one bit an element, one register.
                dst = 1;
                for &k in &vecs {
                    args[k] = 1;
                }
            } else if matches!(name, "vcpop.m" | "vfirst.m" | "viota.m") {
                if let Some(&k) = vecs.first() {
                    args[k] = 1;
                }
            } else if let Some(n) = stem.strip_prefix("vmv").and_then(|r| r.strip_suffix('r')) {
                // vmv2r.v and the like: that many registers, whatever the type.
                let n = n.parse().unwrap_or(1);
                dst = n;
                for &k in &vecs {
                    args[k] = n;
                }
            } else if name == "vrgatherei16.vv" {
                if let Some(&k) = vecs.get(1) {
                    args[k] = registers(l + 4 - sew);
                }
            }
            // A comparison or a carry-out leaves a mask.
            if sfx != "mm" && (stem.starts_with("vms") || stem.starts_with("vmf") || stem == "vmadc") {
                dst = 1;
            }
            // The mask or carry that vmerge, vadc, vcompress and their kin name as
            // their last operand.
            if sfx.len() >= 2 && sfx.ends_with('m') && sfx != "mm" {
                if let Some(&k) = vecs.last() {
                    args[k] = 1;
                }
            }
        }
    }
    Sizes {
        dst,
        args,
        fields: segments,
    }
}

pub fn decode(w: u32) -> Option<VInsn> {
    match w & 0x7f {
        0x57 if (w >> 12) & 7 == 7 => config(w),
        0x57 => arith(w),
        0x77 => crypto(w),
        0x07 => memory(w, true),
        0x27 => memory(w, false),
        _ => None,
    }
}

fn config(w: u32) -> Option<VInsn> {
    let rd = VArg::X(((w >> 7) & 31) as u8);
    let rs1 = ((w >> 15) & 31) as u8;
    let rs2 = ((w >> 20) & 31) as u8;
    let mut v = if w >> 31 == 0 {
        let zimm = ((w >> 20) & 0x7ff) as u16;
        VInsn::new(
            "vsetvli",
            VKind::Config,
            Some(rd),
            vec![VArg::X(rs1), VArg::VType(zimm)],
        )
    } else if w >> 30 == 3 {
        let zimm = ((w >> 20) & 0x3ff) as u16;
        VInsn::new(
            "vsetivli",
            VKind::Config,
            Some(rd),
            vec![VArg::Imm(rs1 as i64), VArg::VType(zimm)],
        )
    } else if w >> 25 == 0x40 {
        VInsn::new(
            "vsetvl",
            VKind::Config,
            Some(rd),
            vec![VArg::X(rs1), VArg::X(rs2)],
        )
    } else {
        return None;
    };
    v.uses_vl = false;
    Some(v)
}

fn memory(w: u32, load: bool) -> Option<VInsn> {
    let width = match (w >> 12) & 7 {
        0 => 8,
        5 => 16,
        6 => 32,
        7 => 64,
        _ => return None,
    };
    let reg = VArg::V(((w >> 7) & 31) as u8);
    let rs1 = ((w >> 15) & 31) as u8;
    let f5 = ((w >> 20) & 31) as u8;
    let vm = (w >> 25) & 1 == 1;
    let mop = (w >> 26) & 3;
    let mew = (w >> 28) & 1;
    let nf = ((w >> 29) & 7) as u8;
    if mew != 0 {
        return None;
    }
    let seg = if nf > 0 {
        format!("seg{}", nf + 1)
    } else {
        String::new()
    };
    let ls = if load { "l" } else { "s" };
    let kind = if load { VKind::Load } else { VKind::Store };
    let mut args = vec![VArg::Mem(rs1)];
    let mut uses_vl = true;
    let mut sets_vl = false;
    let name = match mop {
        0 => match f5 {
            0 => format!("v{ls}{seg}e{width}.v"),
            // Whole registers: one, two, four or eight of them.
            8 => {
                // The register starts a group of that many.
                if !vm || !matches!(nf, 0 | 1 | 3 | 7) || ((w >> 7) & 31) as u8 & nf != 0 {
                    return None;
                }
                uses_vl = false;
                if load {
                    format!("vl{}re{width}.v", nf + 1)
                } else {
                    if width != 8 {
                        return None;
                    }
                    format!("vs{}r.v", nf + 1)
                }
            }
            // A mask: one bit an element.
            11 => {
                if !vm || nf != 0 || width != 8 {
                    return None;
                }
                format!("v{ls}m.v")
            }
            16 if load => {
                sets_vl = true;
                format!("vl{seg}e{width}ff.v")
            }
            _ => return None,
        },
        2 => {
            args.push(VArg::X(f5));
            format!("v{ls}s{seg}e{width}.v")
        }
        _ => {
            args.push(VArg::V(f5));
            let order = if mop == 1 { "u" } else { "o" };
            format!("v{ls}{order}x{seg}ei{width}.v")
        }
    };
    if !vm {
        args.push(VArg::Mask);
    }
    let mut v = if load {
        VInsn::new(name, kind, Some(reg), args)
    } else {
        // The register stored comes first.
        args.insert(0, reg);
        VInsn::new(name, kind, None, args)
    };
    v.uses_vl = uses_vl;
    v.sets_vl = sets_vl;
    Some(v)
}

/// How the operands of an arithmetic instruction are laid out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// `vd, vs2, vs1|rs1|imm, vm` with `.vv`, `.vx`, `.vi`, `.vf`
    Bin,
    /// The same with `.wv`, `.wx`, `.wi`, `.wf`: the first source is twice as wide.
    Wide,
    /// `vd, vs2, vs1|rs1|imm, v0` with `.vvm`, `.vxm`, `.vim`: always masked.
    WithCarry,
    /// `.vvm` with `v0` when masked, else `.vv`.
    CarryOut,
    /// `vd, vs2, vs1, vm` with `.vs`: a reduction.
    Reduce,
    /// `vd, vs1|rs1, vs2, vm`: the destination is the third operand of the product.
    MulAdd,
    /// `vd, vs2, vs1` with `.mm`: on masks, never masked.
    Mask,
}

const VV: u8 = 1;
const VX: u8 = 2;
const VI: u8 = 4;

/// OPIVV / OPIVX / OPIVI: (funct6, name, which of them exist, form, immediate unsigned)
const INT_OPS: &[(u32, &str, u8, Form, bool)] = &[
    (0x00, "vadd", VV | VX | VI, Form::Bin, false),
    (0x01, "vandn", VV | VX, Form::Bin, false),
    (0x02, "vsub", VV | VX, Form::Bin, false),
    (0x03, "vrsub", VX | VI, Form::Bin, false),
    (0x04, "vminu", VV | VX, Form::Bin, false),
    (0x05, "vmin", VV | VX, Form::Bin, false),
    (0x06, "vmaxu", VV | VX, Form::Bin, false),
    (0x07, "vmax", VV | VX, Form::Bin, false),
    (0x09, "vand", VV | VX | VI, Form::Bin, false),
    (0x0a, "vor", VV | VX | VI, Form::Bin, false),
    (0x0b, "vxor", VV | VX | VI, Form::Bin, false),
    (0x0c, "vrgather", VV | VX | VI, Form::Bin, true),
    (0x0e, "vslideup", VX | VI, Form::Bin, true),
    (0x0f, "vslidedown", VX | VI, Form::Bin, true),
    (0x10, "vadc", VV | VX | VI, Form::WithCarry, false),
    (0x11, "vmadc", VV | VX | VI, Form::CarryOut, false),
    (0x12, "vsbc", VV | VX, Form::WithCarry, false),
    (0x13, "vmsbc", VV | VX, Form::CarryOut, false),
    // vror.vi has a six-bit amount, whose top bit is the lowest bit of funct6.
    (0x14, "vror", VV | VX | VI, Form::Bin, true),
    (0x15, "vrol", VV | VX, Form::Bin, false),
    (0x18, "vmseq", VV | VX | VI, Form::Bin, false),
    (0x19, "vmsne", VV | VX | VI, Form::Bin, false),
    (0x1a, "vmsltu", VV | VX, Form::Bin, false),
    (0x1b, "vmslt", VV | VX, Form::Bin, false),
    (0x1c, "vmsleu", VV | VX | VI, Form::Bin, false),
    (0x1d, "vmsle", VV | VX | VI, Form::Bin, false),
    (0x1e, "vmsgtu", VX | VI, Form::Bin, false),
    (0x1f, "vmsgt", VX | VI, Form::Bin, false),
    (0x20, "vsaddu", VV | VX | VI, Form::Bin, false),
    (0x21, "vsadd", VV | VX | VI, Form::Bin, false),
    (0x22, "vssubu", VV | VX, Form::Bin, false),
    (0x23, "vssub", VV | VX, Form::Bin, false),
    (0x25, "vsll", VV | VX | VI, Form::Bin, true),
    (0x27, "vsmul", VV | VX, Form::Bin, false),
    (0x28, "vsrl", VV | VX | VI, Form::Bin, true),
    (0x29, "vsra", VV | VX | VI, Form::Bin, true),
    (0x2a, "vssrl", VV | VX | VI, Form::Bin, true),
    (0x2b, "vssra", VV | VX | VI, Form::Bin, true),
    (0x2c, "vnsrl", VV | VX | VI, Form::Wide, true),
    (0x2d, "vnsra", VV | VX | VI, Form::Wide, true),
    (0x2e, "vnclipu", VV | VX | VI, Form::Wide, true),
    (0x2f, "vnclip", VV | VX | VI, Form::Wide, true),
    (0x30, "vwredsumu", VV, Form::Reduce, false),
    (0x31, "vwredsum", VV, Form::Reduce, false),
    (0x35, "vwsll", VV | VX | VI, Form::Bin, true),
];

/// OPMVV / OPMVX: (funct6, name, which exist, form)
const MUL_OPS: &[(u32, &str, u8, Form)] = &[
    (0x00, "vredsum", VV, Form::Reduce),
    (0x01, "vredand", VV, Form::Reduce),
    (0x02, "vredor", VV, Form::Reduce),
    (0x03, "vredxor", VV, Form::Reduce),
    (0x04, "vredminu", VV, Form::Reduce),
    (0x05, "vredmin", VV, Form::Reduce),
    (0x06, "vredmaxu", VV, Form::Reduce),
    (0x07, "vredmax", VV, Form::Reduce),
    (0x08, "vaaddu", VV | VX, Form::Bin),
    (0x09, "vaadd", VV | VX, Form::Bin),
    (0x0a, "vasubu", VV | VX, Form::Bin),
    (0x0b, "vasub", VV | VX, Form::Bin),
    (0x0c, "vclmul", VV | VX, Form::Bin),
    (0x0d, "vclmulh", VV | VX, Form::Bin),
    (0x0e, "vslide1up", VX, Form::Bin),
    (0x0f, "vslide1down", VX, Form::Bin),
    (0x18, "vmandn", VV, Form::Mask),
    (0x19, "vmand", VV, Form::Mask),
    (0x1a, "vmor", VV, Form::Mask),
    (0x1b, "vmxor", VV, Form::Mask),
    (0x1c, "vmorn", VV, Form::Mask),
    (0x1d, "vmnand", VV, Form::Mask),
    (0x1e, "vmnor", VV, Form::Mask),
    (0x1f, "vmxnor", VV, Form::Mask),
    (0x20, "vdivu", VV | VX, Form::Bin),
    (0x21, "vdiv", VV | VX, Form::Bin),
    (0x22, "vremu", VV | VX, Form::Bin),
    (0x23, "vrem", VV | VX, Form::Bin),
    (0x24, "vmulhu", VV | VX, Form::Bin),
    (0x25, "vmul", VV | VX, Form::Bin),
    (0x26, "vmulhsu", VV | VX, Form::Bin),
    (0x27, "vmulh", VV | VX, Form::Bin),
    (0x29, "vmadd", VV | VX, Form::MulAdd),
    (0x2b, "vnmsub", VV | VX, Form::MulAdd),
    (0x2d, "vmacc", VV | VX, Form::MulAdd),
    (0x2f, "vnmsac", VV | VX, Form::MulAdd),
    (0x30, "vwaddu", VV | VX, Form::Bin),
    (0x31, "vwadd", VV | VX, Form::Bin),
    (0x32, "vwsubu", VV | VX, Form::Bin),
    (0x33, "vwsub", VV | VX, Form::Bin),
    (0x34, "vwaddu", VV | VX, Form::Wide),
    (0x35, "vwadd", VV | VX, Form::Wide),
    (0x36, "vwsubu", VV | VX, Form::Wide),
    (0x37, "vwsub", VV | VX, Form::Wide),
    (0x38, "vwmulu", VV | VX, Form::Bin),
    (0x3a, "vwmulsu", VV | VX, Form::Bin),
    (0x3b, "vwmul", VV | VX, Form::Bin),
    (0x3c, "vwmaccu", VV | VX, Form::MulAdd),
    (0x3d, "vwmacc", VV | VX, Form::MulAdd),
    (0x3e, "vwmaccus", VX, Form::MulAdd),
    (0x3f, "vwmaccsu", VV | VX, Form::MulAdd),
];

/// OPFVV / OPFVF: (funct6, name, which exist (VX stands for the float register), form)
const FP_OPS: &[(u32, &str, u8, Form)] = &[
    (0x00, "vfadd", VV | VX, Form::Bin),
    (0x01, "vfredusum", VV, Form::Reduce),
    (0x02, "vfsub", VV | VX, Form::Bin),
    (0x03, "vfredosum", VV, Form::Reduce),
    (0x04, "vfmin", VV | VX, Form::Bin),
    (0x05, "vfredmin", VV, Form::Reduce),
    (0x06, "vfmax", VV | VX, Form::Bin),
    (0x07, "vfredmax", VV, Form::Reduce),
    (0x08, "vfsgnj", VV | VX, Form::Bin),
    (0x09, "vfsgnjn", VV | VX, Form::Bin),
    (0x0a, "vfsgnjx", VV | VX, Form::Bin),
    (0x0e, "vfslide1up", VX, Form::Bin),
    (0x0f, "vfslide1down", VX, Form::Bin),
    (0x18, "vmfeq", VV | VX, Form::Bin),
    (0x19, "vmfle", VV | VX, Form::Bin),
    (0x1b, "vmflt", VV | VX, Form::Bin),
    (0x1c, "vmfne", VV | VX, Form::Bin),
    (0x1d, "vmfgt", VX, Form::Bin),
    (0x1f, "vmfge", VX, Form::Bin),
    (0x20, "vfdiv", VV | VX, Form::Bin),
    (0x21, "vfrdiv", VX, Form::Bin),
    (0x24, "vfmul", VV | VX, Form::Bin),
    (0x27, "vfrsub", VX, Form::Bin),
    (0x28, "vfmadd", VV | VX, Form::MulAdd),
    (0x29, "vfnmadd", VV | VX, Form::MulAdd),
    (0x2a, "vfmsub", VV | VX, Form::MulAdd),
    (0x2b, "vfnmsub", VV | VX, Form::MulAdd),
    (0x2c, "vfmacc", VV | VX, Form::MulAdd),
    (0x2d, "vfnmacc", VV | VX, Form::MulAdd),
    (0x2e, "vfmsac", VV | VX, Form::MulAdd),
    (0x2f, "vfnmsac", VV | VX, Form::MulAdd),
    (0x30, "vfwadd", VV | VX, Form::Bin),
    (0x31, "vfwredusum", VV, Form::Reduce),
    (0x32, "vfwsub", VV | VX, Form::Bin),
    (0x33, "vfwredosum", VV, Form::Reduce),
    (0x34, "vfwadd", VV | VX, Form::Wide),
    (0x36, "vfwsub", VV | VX, Form::Wide),
    (0x38, "vfwmul", VV | VX, Form::Bin),
    (0x3b, "vfwmaccbf16", VV | VX, Form::MulAdd),
    (0x3c, "vfwmacc", VV | VX, Form::MulAdd),
    (0x3d, "vfwnmacc", VV | VX, Form::MulAdd),
    (0x3e, "vfwmsac", VV | VX, Form::MulAdd),
    (0x3f, "vfwnmsac", VV | VX, Form::MulAdd),
];

/// `vfcvt` and friends, selected by the vs1 field (funct6 0x12 of OPFVV).
const FP_CONVERT: &[(u8, &str)] = &[
    (0x00, "vfcvt.xu.f.v"),
    (0x01, "vfcvt.x.f.v"),
    (0x02, "vfcvt.f.xu.v"),
    (0x03, "vfcvt.f.x.v"),
    (0x06, "vfcvt.rtz.xu.f.v"),
    (0x07, "vfcvt.rtz.x.f.v"),
    (0x08, "vfwcvt.xu.f.v"),
    (0x09, "vfwcvt.x.f.v"),
    (0x0a, "vfwcvt.f.xu.v"),
    (0x0b, "vfwcvt.f.x.v"),
    (0x0c, "vfwcvt.f.f.v"),
    (0x0d, "vfwcvtbf16.f.f.v"),
    (0x0e, "vfwcvt.rtz.xu.f.v"),
    (0x0f, "vfwcvt.rtz.x.f.v"),
    (0x10, "vfncvt.xu.f.w"),
    (0x11, "vfncvt.x.f.w"),
    (0x12, "vfncvt.f.xu.w"),
    (0x13, "vfncvt.f.x.w"),
    (0x14, "vfncvt.f.f.w"),
    (0x15, "vfncvt.rod.f.f.w"),
    (0x16, "vfncvt.rtz.xu.f.w"),
    (0x17, "vfncvt.rtz.x.f.w"),
    (0x1d, "vfncvtbf16.f.f.w"),
];

/// Vector cryptography (OP-VE). All of it works on groups of elements (128 or 256
/// bits), never under a mask; `.vs` takes one group of its source for every group of
/// the destination; `.vi` has a round number.
fn crypto(w: u32) -> Option<VInsn> {
    let f3 = (w >> 12) & 7;
    let f6 = w >> 26;
    let vm = (w >> 25) & 1 == 1;
    let vd = VArg::V(((w >> 7) & 31) as u8);
    let s1 = ((w >> 15) & 31) as u8;
    let vs2 = VArg::V(((w >> 20) & 31) as u8);
    if f3 != 2 || !vm {
        return None;
    }
    // (name, the destination is an operand too)
    let unary = |s1: u8, vs: bool| -> Option<(&'static str, bool)> {
        Some(match (s1, vs) {
            (0, false) => ("vaesdm.vv", true),
            (0, true) => ("vaesdm.vs", true),
            (1, false) => ("vaesdf.vv", true),
            (1, true) => ("vaesdf.vs", true),
            (2, false) => ("vaesem.vv", true),
            (2, true) => ("vaesem.vs", true),
            (3, false) => ("vaesef.vv", true),
            (3, true) => ("vaesef.vs", true),
            (7, true) => ("vaesz.vs", true),
            (16, false) => ("vsm4r.vv", true),
            (16, true) => ("vsm4r.vs", true),
            (17, false) => ("vgmul.vv", true),
            _ => return None,
        })
    };
    let (name, reads_dst, args) = match f6 {
        0x28 | 0x29 => {
            let (name, rd) = unary(s1, f6 == 0x29)?;
            (name, rd, vec![vs2])
        }
        0x20 => ("vsm3me.vv", false, vec![vs2, VArg::V(s1)]),
        0x21 => ("vsm4k.vi", false, vec![vs2, VArg::Imm(s1 as i64)]),
        0x22 => ("vaeskf1.vi", false, vec![vs2, VArg::Imm(s1 as i64)]),
        0x2a => ("vaeskf2.vi", true, vec![vs2, VArg::Imm(s1 as i64)]),
        0x2b => ("vsm3c.vi", true, vec![vs2, VArg::Imm(s1 as i64)]),
        0x2c => ("vghsh.vv", true, vec![vs2, VArg::V(s1)]),
        0x2d => ("vsha2ms.vv", true, vec![vs2, VArg::V(s1)]),
        0x2e => ("vsha2ch.vv", true, vec![vs2, VArg::V(s1)]),
        0x2f => ("vsha2cl.vv", true, vec![vs2, VArg::V(s1)]),
        _ => return None,
    };
    let mut v = VInsn::new(name, VKind::Arith, Some(vd), args);
    v.reads_dst = reads_dst;
    Some(v)
}

fn arith(w: u32) -> Option<VInsn> {
    let f3 = (w >> 12) & 7;
    let f6 = w >> 26;
    let vm = (w >> 25) & 1 == 1;
    let vd = ((w >> 7) & 31) as u8;
    let s1 = ((w >> 15) & 31) as u8;
    let vs2 = ((w >> 20) & 31) as u8;
    let simm = ((s1 as i64) << 59) >> 59;
    let a = VKind::Arith;
    // Which of the three source kinds this encoding is, and its operand.
    let (which, src, sfx) = match f3 {
        0 | 1 | 2 => (VV, VArg::V(s1), "v"),
        3 => (VI, VArg::Imm(simm), "i"),
        4 | 6 => (VX, VArg::X(s1), "x"),
        _ => (VX, VArg::F(s1), "f"),
    };
    let unary = |name: &str, dst: VArg, args: Vec<VArg>| -> Option<VInsn> {
        let mut args = args;
        if !vm {
            args.push(VArg::Mask);
        }
        Some(VInsn::new(name, a, Some(dst), args))
    };
    // The encodings that share a funct6 and differ in a register field.
    match (f3, f6) {
        // vmerge / vmv.v.*
        (0 | 3 | 4, 0x17) => {
            return if vm {
                if vs2 != 0 {
                    return None;
                }
                Some(VInsn::new(
                    format!("vmv.v.{sfx}"),
                    a,
                    Some(VArg::V(vd)),
                    vec![src],
                ))
            } else {
                Some(VInsn::new(
                    format!("vmerge.v{sfx}m"),
                    a,
                    Some(VArg::V(vd)),
                    vec![VArg::V(vs2), src, VArg::V(0)],
                ))
            };
        }
        (5, 0x17) => {
            return if vm {
                if vs2 != 0 {
                    return None;
                }
                Some(VInsn::new("vfmv.v.f", a, Some(VArg::V(vd)), vec![src]))
            } else {
                Some(VInsn::new(
                    "vfmerge.vfm",
                    a,
                    Some(VArg::V(vd)),
                    vec![VArg::V(vs2), src, VArg::V(0)],
                ))
            };
        }
        // vmv<n>r.v: whole registers, whatever vl is.
        (3, 0x27) => {
            // Both registers start a group of that many.
            if !vm || !matches!(s1, 0 | 1 | 3 | 7) || (vd | vs2) & s1 != 0 {
                return None;
            }
            let mut v = VInsn::new(
                format!("vmv{}r.v", s1 + 1),
                a,
                Some(VArg::V(vd)),
                vec![VArg::V(vs2)],
            );
            v.uses_vl = false;
            return Some(v);
        }
        (0, 0x0e) => {
            return unary("vrgatherei16.vv", VArg::V(vd), vec![VArg::V(vs2), VArg::V(s1)]);
        }
        (2, 0x10) => {
            return match s1 {
                0 => {
                    if !vm {
                        return None;
                    }
                    let mut v =
                        VInsn::new("vmv.x.s", a, Some(VArg::X(vd)), vec![VArg::V(vs2)]);
                    v.uses_vl = false;
                    Some(v)
                }
                16 => unary("vcpop.m", VArg::X(vd), vec![VArg::V(vs2)]),
                17 => unary("vfirst.m", VArg::X(vd), vec![VArg::V(vs2)]),
                _ => None,
            };
        }
        (6, 0x10) => {
            if !vm || vs2 != 0 {
                return None;
            }
            return Some(VInsn::new("vmv.s.x", a, Some(VArg::V(vd)), vec![VArg::X(s1)]));
        }
        (3, 0x15) => {
            let mut args = vec![VArg::V(vs2), VArg::Imm(32 + s1 as i64)];
            if !vm {
                args.push(VArg::Mask);
            }
            return Some(VInsn::new("vror.vi", a, Some(VArg::V(vd)), args));
        }
        (2, 0x12) => {
            let name = match s1 {
                8 => "vbrev8.v",
                9 => "vrev8.v",
                10 => "vbrev.v",
                12 => "vclz.v",
                13 => "vctz.v",
                14 => "vcpop.v",
                2 => "vzext.vf8",
                3 => "vsext.vf8",
                4 => "vzext.vf4",
                5 => "vsext.vf4",
                6 => "vzext.vf2",
                7 => "vsext.vf2",
                _ => return None,
            };
            return unary(name, VArg::V(vd), vec![VArg::V(vs2)]);
        }
        (2, 0x14) => {
            return match s1 {
                1 => unary("vmsbf.m", VArg::V(vd), vec![VArg::V(vs2)]),
                2 => unary("vmsof.m", VArg::V(vd), vec![VArg::V(vs2)]),
                3 => unary("vmsif.m", VArg::V(vd), vec![VArg::V(vs2)]),
                16 => unary("viota.m", VArg::V(vd), vec![VArg::V(vs2)]),
                17 => {
                    if vs2 != 0 {
                        return None;
                    }
                    unary("vid.v", VArg::V(vd), vec![])
                }
                _ => None,
            };
        }
        (2, 0x17) => {
            if !vm {
                return None;
            }
            return Some(VInsn::new(
                "vcompress.vm",
                a,
                Some(VArg::V(vd)),
                vec![VArg::V(vs2), VArg::V(s1)],
            ));
        }
        (1, 0x10) => {
            if !vm || s1 != 0 {
                return None;
            }
            let mut v = VInsn::new("vfmv.f.s", a, Some(VArg::F(vd)), vec![VArg::V(vs2)]);
            v.uses_vl = false;
            return Some(v);
        }
        (5, 0x10) => {
            if !vm || vs2 != 0 {
                return None;
            }
            return Some(VInsn::new("vfmv.s.f", a, Some(VArg::V(vd)), vec![VArg::F(s1)]));
        }
        (1, 0x12) => {
            let name = FP_CONVERT.iter().find(|c| c.0 == s1)?.1;
            return unary(name, VArg::V(vd), vec![VArg::V(vs2)]);
        }
        (1, 0x13) => {
            let name = match s1 {
                0 => "vfsqrt.v",
                4 => "vfrsqrt7.v",
                5 => "vfrec7.v",
                16 => "vfclass.v",
                _ => return None,
            };
            return unary(name, VArg::V(vd), vec![VArg::V(vs2)]);
        }
        _ => {}
    }
    let (stem, forms, form, unsigned) = match f3 {
        0 | 3 | 4 => {
            let e = INT_OPS.iter().find(|e| e.0 == f6)?;
            (e.1, e.2, e.3, e.4)
        }
        2 | 6 => {
            let e = MUL_OPS.iter().find(|e| e.0 == f6)?;
            (e.1, e.2, e.3, false)
        }
        _ => {
            let e = FP_OPS.iter().find(|e| e.0 == f6)?;
            (e.1, e.2, e.3, false)
        }
    };
    if forms & which == 0 {
        return None;
    }
    let src = match src {
        VArg::Imm(_) if unsigned => VArg::Imm(s1 as i64),
        s => s,
    };
    let dst = Some(VArg::V(vd));
    let mut v = match form {
        Form::Bin | Form::Wide => {
            let first = if form == Form::Wide { "w" } else { "v" };
            let mut args = vec![VArg::V(vs2), src];
            if !vm {
                args.push(VArg::Mask);
            }
            VInsn::new(format!("{stem}.{first}{sfx}"), a, dst, args)
        }
        Form::WithCarry => {
            if vm {
                return None;
            }
            VInsn::new(
                format!("{stem}.v{sfx}m"),
                a,
                dst,
                vec![VArg::V(vs2), src, VArg::V(0)],
            )
        }
        Form::CarryOut => {
            if vm {
                VInsn::new(format!("{stem}.v{sfx}"), a, dst, vec![VArg::V(vs2), src])
            } else {
                VInsn::new(
                    format!("{stem}.v{sfx}m"),
                    a,
                    dst,
                    vec![VArg::V(vs2), src, VArg::V(0)],
                )
            }
        }
        Form::Reduce => {
            let mut args = vec![VArg::V(vs2), src];
            if !vm {
                args.push(VArg::Mask);
            }
            VInsn::new(format!("{stem}.vs"), a, dst, args)
        }
        Form::MulAdd => {
            let mut args = vec![src, VArg::V(vs2)];
            if !vm {
                args.push(VArg::Mask);
            }
            let mut v = VInsn::new(format!("{stem}.v{sfx}"), a, dst, args);
            v.reads_dst = true;
            v
        }
        Form::Mask => {
            if !vm {
                return None;
            }
            VInsn::new(format!("{stem}.mm"), a, dst, vec![VArg::V(vs2), src])
        }
    };
    // Elements below the offset keep what the destination held.
    if stem == "vslideup" {
        v.reads_dst = true;
    }
    Some(v)
}

fn arg_text(a: &VArg, hex: bool) -> String {
    let num = |i: i64| -> String {
        if !hex {
            i.to_string()
        } else if i < 0 {
            format!("-0x{:x}", i.unsigned_abs())
        } else {
            format!("0x{i:x}")
        }
    };
    match a {
        VArg::V(n) => format!("v{n}"),
        VArg::X(n) => XNAMES[(*n & 31) as usize].to_string(),
        VArg::F(n) => FNAMES[(*n & 31) as usize].to_string(),
        VArg::Imm(i) => num(*i),
        VArg::Mem(n) => format!("({})", XNAMES[(*n & 31) as usize]),
        VArg::Mask => "v0.t".to_string(),
        VArg::VType(z) => vtype_text(*z).unwrap_or_else(|| num(*z as i64)),
    }
}

/// The instruction as `llvm-objdump` prints it; `hex`: immediates the way its
/// `-M no-aliases` mode writes them.
pub fn format(v: &VInsn, hex: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(d) = &v.dst {
        parts.push(arg_text(d, hex));
    }
    parts.extend(v.args.iter().map(|a| arg_text(a, hex)));
    if parts.is_empty() {
        v.name.clone()
    } else {
        format!("{} {}", v.name, parts.join(", "))
    }
}
