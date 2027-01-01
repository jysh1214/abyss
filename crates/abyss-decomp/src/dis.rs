//! Linear-sweep decoding for both architectures, shared by the public `disassemble`
//! and by the CFG builder / lifters.

use crate::rv::{self, RvInsn};
use crate::{Arch, Insn, InsnKind};
use iced_x86::{
    Decoder, DecoderError, DecoderOptions, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind,
};

#[derive(Debug, Clone)]
pub(crate) enum Raw {
    X86(Instruction),
    Rv(RvInsn),
    Bad,
}

/// One decoded instruction without its text.
#[derive(Debug, Clone)]
pub(crate) struct Dec {
    pub addr: u64,
    pub len: u8,
    pub kind: InsnKind,
    pub target: Option<u64>,
    pub raw: Raw,
}

impl Dec {
    pub fn end(&self) -> u64 {
        self.addr.wrapping_add(self.len as u64)
    }
}

fn x86_kind(i: &Instruction) -> (InsnKind, Option<u64>) {
    let near = |i: &Instruction| {
        matches!(
            i.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    };
    match i.mnemonic() {
        Mnemonic::Call => {
            if i.op_count() == 1 && near(i) {
                (InsnKind::Call, Some(i.near_branch_target()))
            } else {
                (InsnKind::IndirectCall, None)
            }
        }
        Mnemonic::Jmp => {
            if i.op_count() == 1 && near(i) {
                (InsnKind::Jump, Some(i.near_branch_target()))
            } else {
                (InsnKind::IndirectJump, None)
            }
        }
        Mnemonic::Ret | Mnemonic::Retf | Mnemonic::Iret | Mnemonic::Iretd | Mnemonic::Iretq => {
            (InsnKind::Ret, None)
        }
        Mnemonic::Ud2
        | Mnemonic::Ud0
        | Mnemonic::Ud1
        | Mnemonic::Int3
        | Mnemonic::Hlt
        | Mnemonic::Int1 => (InsnKind::Trap, None),
        _ => {
            if i.op_count() >= 1 && near(i) {
                // jcc, loop/loopcc, jrcxz, xbegin
                (InsnKind::CondJump, Some(i.near_branch_target()))
            } else {
                (InsnKind::Other, None)
            }
        }
    }
}

pub(crate) fn decode_all(arch: Arch, code: &[u8], addr: u64) -> Vec<Dec> {
    match arch {
        Arch::X86_64 => decode_x86(code, addr),
        Arch::Riscv64 => decode_rv(code, addr),
    }
}

fn decode_x86(code: &[u8], addr: u64) -> Vec<Dec> {
    let mut out = Vec::with_capacity(code.len() / 4 + 1);
    let mut dec = Decoder::with_ip(64, code, addr, DecoderOptions::NONE);
    let mut pos = 0usize;
    let mut ins = Instruction::default();
    while pos < code.len() {
        let a = addr.wrapping_add(pos as u64);
        // set_position only fails past the end, which the loop condition excludes.
        if dec.set_position(pos).is_err() {
            break;
        }
        dec.set_ip(a);
        dec.decode_out(&mut ins);
        if ins.is_invalid() {
            if dec.last_error() == DecoderError::NoMoreBytes {
                // Truncated final instruction: everything that is left is one entry.
                let rest = code.len() - pos;
                out.push(Dec {
                    addr: a,
                    len: rest.min(255) as u8,
                    kind: InsnKind::Invalid,
                    target: None,
                    raw: Raw::Bad,
                });
                // `rest` is at most 14 for x86, so this always ends the loop.
                pos += rest.min(255);
                continue;
            }
            out.push(Dec {
                addr: a,
                len: 1,
                kind: InsnKind::Invalid,
                target: None,
                raw: Raw::Bad,
            });
            pos += 1;
            continue;
        }
        let len = ins.len().max(1);
        let (kind, target) = x86_kind(&ins);
        out.push(Dec {
            addr: a,
            len: len as u8,
            kind,
            target,
            raw: Raw::X86(ins),
        });
        pos += len;
    }
    out
}

fn decode_rv(code: &[u8], addr: u64) -> Vec<Dec> {
    let mut out = Vec::with_capacity(code.len() / 3 + 1);
    let mut pos = 0usize;
    while pos < code.len() {
        let a = addr.wrapping_add(pos as u64);
        match rv::decode(&code[pos..]) {
            Some(i) => {
                let (kind, target) = rv::classify(&i, a);
                let raw = if i.op == rv::Op::Invalid {
                    Raw::Bad
                } else {
                    Raw::Rv(i)
                };
                out.push(Dec {
                    addr: a,
                    len: i.len,
                    kind,
                    target,
                    raw,
                });
                pos += i.len as usize;
            }
            None => {
                let rest = code.len() - pos;
                out.push(Dec {
                    addr: a,
                    len: rest as u8,
                    kind: InsnKind::Invalid,
                    target: None,
                    raw: Raw::Bad,
                });
                pos += rest;
            }
        }
    }
    out
}

pub(crate) struct Texter {
    fmt: IntelFormatter,
}

impl Texter {
    pub fn new() -> Texter {
        let mut fmt = IntelFormatter::new();
        let o = fmt.options_mut();
        o.set_uppercase_hex(false);
        o.set_hex_prefix("0x");
        o.set_hex_suffix("");
        o.set_space_after_operand_separator(true);
        o.set_branch_leading_zeros(false);
        o.set_show_branch_size(false);
        o.set_rip_relative_addresses(false);
        o.set_memory_size_options(iced_x86::MemorySizeOptions::Minimal);
        o.set_small_hex_numbers_in_decimal(true);
        o.set_signed_immediate_operands(false);
        Texter { fmt }
    }

    pub fn text(&mut self, d: &Dec, code: &[u8], base: u64) -> String {
        match &d.raw {
            Raw::X86(i) => {
                let mut s = String::new();
                self.fmt.format(i, &mut s);
                s
            }
            Raw::Rv(i) => rv::format(i, d.addr, rv::Style::Alias),
            Raw::Bad => {
                let off = d.addr.wrapping_sub(base) as usize;
                let end = (off + d.len as usize).min(code.len());
                let bytes = code.get(off..end).unwrap_or(&[]);
                let mut s = String::from(".byte ");
                for (k, b) in bytes.iter().enumerate() {
                    if k > 0 {
                        s.push_str(", ");
                    }
                    s.push_str(&format!("{b:#04x}"));
                }
                s
            }
        }
    }
}

pub(crate) fn disassemble(arch: Arch, code: &[u8], addr: u64) -> Vec<Insn> {
    let decs = decode_all(arch, code, addr);
    let mut t = Texter::new();
    decs.iter()
        .map(|d| Insn {
            addr: d.addr,
            len: d.len,
            text: t.text(d, code, addr),
            kind: d.kind,
            target: d.target,
        })
        .collect()
}
