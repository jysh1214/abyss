//! Decoder agreement with `llvm-objdump` (see `tests/fixtures/build.sh` for how the
//! `.objdump` files are produced): instruction boundaries, `InsnKind` and direct targets
//! on both architectures, and for RISC-V the full text in `-M no-aliases` spelling.

mod common;

use abyss_decomp::rv::{self, Style};
use abyss_decomp::{disassemble, Arch, Insn, InsnKind};

struct Expect {
    addr: u64,
    text: String,
}

/// x86 prefixes objdump prints on a line of their own (at the prefix byte's address).
const PREFIX_LINES: &[&str] = &[
    "lock", "rep", "repe", "repne", "data16", "data32", "addr32", "cs", "ds", "es", "fs", "gs",
    "ss", "notrack", "bnd", "xacquire", "xrelease", "rex64",
];

fn parse(text: &str) -> Vec<Expect> {
    let mut out: Vec<Expect> = Vec::new();
    let mut pending: Option<u64> = None;
    for line in text.lines() {
        let mut it = line.splitn(2, '\t');
        let (Some(a), Some(rest)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(addr) = u64::from_str_radix(a, 16) else {
            continue;
        };
        let t = rest.replace('\t', " ");
        let t = t.trim().to_string();
        if PREFIX_LINES.contains(&t.as_str()) {
            pending.get_or_insert(addr);
            continue;
        }
        out.push(Expect {
            addr: pending.take().unwrap_or(addr),
            text: t,
        });
    }
    out
}

fn target_of(ops: &str) -> Option<u64> {
    let last = ops.rsplit(',').next()?.trim();
    u64::from_str_radix(last.strip_prefix("0x")?, 16).ok()
}

fn expect_x86(text: &str) -> (InsnKind, Option<u64>) {
    let mut words = text.split_whitespace();
    let mut m = words.next().unwrap_or("");
    // `rep ret` and friends: the prefix is part of the line.
    while PREFIX_LINES.contains(&m) || m == "repz" {
        m = words.next().unwrap_or("");
    }
    let ops = text.splitn(2, m).nth(1).unwrap_or("").trim();
    let direct = ops.starts_with("0x");
    match m {
        "call" if direct => (InsnKind::Call, target_of(ops)),
        "call" => (InsnKind::IndirectCall, None),
        "jmp" if direct => (InsnKind::Jump, target_of(ops)),
        "jmp" => (InsnKind::IndirectJump, None),
        "ret" | "retf" | "iret" | "iretd" | "iretq" => (InsnKind::Ret, None),
        "ud2" | "ud0" | "ud1" | "int3" | "hlt" | "int1" | "icebp" => (InsnKind::Trap, None),
        "(bad)" => (InsnKind::Invalid, None),
        _ if (m.starts_with('j') || m.starts_with("loop") || m == "xbegin") && direct => {
            (InsnKind::CondJump, target_of(ops))
        }
        _ => (InsnKind::Other, None),
    }
}

fn expect_rv(text: &str) -> (InsnKind, Option<u64>) {
    let m = text.split_whitespace().next().unwrap_or("");
    let ops = text[m.len()..].trim();
    match m {
        "jal" => {
            if ops.starts_with("zero,") {
                (InsnKind::Jump, target_of(ops))
            } else {
                (InsnKind::Call, target_of(ops))
            }
        }
        "c.j" => (InsnKind::Jump, target_of(ops)),
        "jalr" => {
            if ops == "zero, 0x0(ra)" {
                (InsnKind::Ret, None)
            } else if ops.starts_with("zero,") {
                (InsnKind::IndirectJump, None)
            } else {
                (InsnKind::IndirectCall, None)
            }
        }
        "c.jr" => {
            if ops == "ra" {
                (InsnKind::Ret, None)
            } else {
                (InsnKind::IndirectJump, None)
            }
        }
        "c.jalr" => (InsnKind::IndirectCall, None),
        "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "c.beqz" | "c.bnez" => {
            (InsnKind::CondJump, target_of(ops))
        }
        "ebreak" | "c.ebreak" | "unimp" | "c.unimp" => (InsnKind::Trap, None),
        "<unknown>" => (InsnKind::Invalid, None),
        _ => (InsnKind::Other, None),
    }
}

#[derive(Default, Debug)]
struct Report {
    insns: usize,
    boundary: usize,
    kind: usize,
    text: usize,
    examples: Vec<String>,
}

fn compare(arch: Arch, base: u64, code: &[u8], exp: &[Expect]) -> Report {
    let got: Vec<Insn> = disassemble(arch, code, base);
    assert_eq!(
        got.iter().map(|i| i.len as usize).sum::<usize>(),
        code.len(),
        "lengths must cover the section"
    );
    let mut r = Report {
        insns: exp.len(),
        ..Default::default()
    };
    let note = |r: &mut Report, s: String| {
        if r.examples.len() < 12 {
            r.examples.push(s);
        }
    };
    let (mut i, mut j) = (0usize, 0usize);
    while i < got.len() && j < exp.len() {
        let (g, e) = (&got[i], &exp[j]);
        if g.addr != e.addr {
            r.boundary += 1;
            note(
                &mut r,
                format!(
                    "boundary: ours {:#x} `{}` vs objdump {:#x} `{}`",
                    g.addr, g.text, e.addr, e.text
                ),
            );
            if g.addr < e.addr {
                i += 1;
            } else {
                j += 1;
            }
            continue;
        }
        let want = match arch {
            Arch::X86_64 => expect_x86(&e.text),
            Arch::Riscv64 => expect_rv(&e.text),
        };
        if (g.kind, g.target) != want {
            r.kind += 1;
            note(
                &mut r,
                format!(
                    "kind at {:#x}: ours {:?} {:?} `{}` vs objdump `{}`",
                    g.addr, g.kind, g.target, g.text, e.text
                ),
            );
        }
        if arch == Arch::Riscv64 {
            let off = (g.addr - base) as usize;
            let ours = match rv::decode(&code[off..]) {
                Some(ins) => rv::format(&ins, g.addr, Style::NoAlias),
                None => "<truncated>".to_string(),
            };
            if ours != e.text {
                r.text += 1;
                note(
                    &mut r,
                    format!(
                        "text at {:#x}: ours `{ours}` vs objdump `{}`",
                        g.addr, e.text
                    ),
                );
            }
        }
        i += 1;
        j += 1;
    }
    r
}

fn fixture(name: &str) -> (common::Image, Vec<Expect>) {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let img = common::Image::load(&format!("{dir}/{name}")).expect("fixture binary");
    let text = std::fs::read_to_string(format!("{dir}/{name}.objdump")).expect("fixture objdump");
    (img, parse(&text))
}

fn check_fixture(name: &str) {
    let (img, exp) = fixture(name);
    let (base, code) = img.section(".text").expect(".text");
    let r = compare(img.arch, base, code, &exp);
    println!(
        "{name}: {} instructions, {} boundary, {} kind/target, {} text mismatches",
        r.insns, r.boundary, r.kind, r.text
    );
    assert!(r.insns > 150, "objdump fixture looks empty");
    assert_eq!((r.boundary, r.kind, r.text), (0, 0, 0), "{:#?}", r.examples);
}

#[test]
fn x86_o0_matches_objdump() {
    check_fixture("q_x86_O0");
}

#[test]
fn x86_o2_matches_objdump() {
    check_fixture("q_x86_O2");
}

#[test]
fn riscv_o0_matches_objdump() {
    check_fixture("q_rv_O0");
}

#[test]
fn riscv_o2_matches_objdump() {
    check_fixture("q_rv_O2");
}

#[test]
fn riscv_rva23_fixtures_match_objdump() {
    check_fixture("q_rv_rva23");
    check_fixture("b_rv_rva23");
    // With the optional scalar extensions on.
    check_fixture("b_rv_rva23opt");
}

/// Whole `.text` of a static libc. Needs `ABYSS_DECOMP_CORPUS` (see `build.sh corpus`).
fn check_corpus(name: &str) {
    let Ok(dir) = std::env::var("ABYSS_DECOMP_CORPUS") else {
        eprintln!("decoder corpus {name}: skipped (ABYSS_DECOMP_CORPUS not set)");
        return;
    };
    let img = common::Image::load(&format!("{dir}/{name}")).expect("corpus binary");
    let text = std::fs::read_to_string(format!("{dir}/{name}.objdump")).expect("corpus objdump");
    let exp = parse(&text);
    let (base, code) = img.section(".text").expect(".text");
    let r = compare(img.arch, base, code, &exp);
    println!(
        "decoder corpus {name}: {} instructions, {} boundary, {} kind/target, {} text mismatches\n{:#?}",
        r.insns, r.boundary, r.kind, r.text, r.examples
    );
    assert_eq!(r.boundary, 0, "instruction boundaries differ from objdump");
    assert_eq!(r.kind, 0, "instruction kinds differ from objdump");
    assert_eq!(r.text, 0, "RISC-V text differs from objdump");
}

#[test]
fn x86_static_libc_matches_objdump() {
    check_corpus("static_x86");
}

#[test]
fn riscv_static_libc_matches_objdump() {
    check_corpus("static_rv");
}

#[test]
fn riscv_alias_spelling() {
    // (bytes, expected public text at address 0x1000)
    let cases: &[(&[u8], &str)] = &[
        (&[0x82, 0x80], "ret"),
        (&[0x01, 0x00], "nop"),
        (&[0x13, 0x00, 0x00, 0x00], "nop"),
        (&[0x41, 0x11], "addi sp, sp, -16"),
        (&[0x2a, 0x86], "mv a2, a0"),
        (&[0x01, 0x45], "li a0, 0"),
        (&[0x06, 0xe4], "sd ra, 8(sp)"),
        (&[0x63, 0x0a, 0x05, 0x00], "beqz a0, 0x1014"),
        (&[0xef, 0x00, 0x00, 0x01], "jal 0x1010"),
        (&[0x6f, 0x00, 0x00, 0x01], "j 0x1010"),
        (&[0x02, 0x85], "jr a0"),
        (&[0x02, 0x95], "jalr a0"),
        (&[0x3b, 0x05, 0xb5, 0x00], "addw a0, a0, a1"),
        (&[0x53, 0x75, 0xb5, 0x02], "fadd.d fa0, fa0, fa1"),
        (&[0x53, 0x15, 0xb5, 0xa2], "flt.d a0, fa0, fa1"),
        (&[0x73, 0x00, 0x10, 0x00], "ebreak"),
        (&[0x00, 0x00], "unimp"),
        (&[0x57, 0x70, 0x00, 0x0d], "vsetvli zero, zero, e32, m1, ta, ma"),
        (&[0x07, 0x80, 0x05, 0x02], "vle8.v v0, (a1)"),
        (&[0x57, 0x34, 0x88, 0x00], "vadd.vi v8, v8, -16, v0.t"),
        (&[0x0b, 0x00, 0x00, 0x00], ".byte 0x0b, 0x00, 0x00, 0x00"),
        // RVA23: the public spelling has decimal numbers, and names for what is
        // written as a base instruction that does nothing.
        (&[0x33, 0x65, 0xb5, 0x20], "sh3add a0, a0, a1"),
        (&[0x3b, 0x05, 0x05, 0x08], "zext.w a0, a0"),
        (&[0x13, 0x55, 0x85, 0x6b], "rev8 a0, a0"),
        (&[0x13, 0x15, 0x85, 0x4a], "bclri a0, a0, 40"),
        (&[0x71, 0x9d], "zext.w a0, a0"),
        (&[0x61, 0x9d], "andi a0, a0, 255"),
        (&[0x2c, 0x81], "lbu a1, 2(a0)"),
        (&[0x53, 0x05, 0x16, 0xf2], "fli.d fa0, 0.5"),
        (&[0x0f, 0x00, 0x00, 0x01], "pause"),
        (&[0x33, 0x00, 0x20, 0x00], "ntl.p1"),
        // What the profile leaves optional, and what only a kernel executes.
        (&[0x17, 0x10, 0x00, 0x00], "lpad 1"),
        (&[0x33, 0x95, 0xc5, 0x0a], "clmul a0, a1, a2"),
        (&[0x2f, 0x25, 0xb6, 0x28], "amocas.w a0, a1, (a2)"),
        (&[0x2f, 0x15, 0xb6, 0x00], "amoadd.h a0, a1, (a2)"),
        (&[0x2f, 0x35, 0xb6, 0x48], "ssamoswap.d a0, a1, (a2)"),
        (&[0x53, 0xf5, 0xc5, 0x04], "fadd.h fa0, fa1, fa2"),
        (&[0x53, 0x05, 0x18, 0xf4], "fli.h fa0, 1.0"),
        (&[0x53, 0xf5, 0x85, 0x44], "fcvt.bf16.s fa0, fa1, dyn"),
        (&[0x73, 0xc5, 0x05, 0x60], "hlv.b a0, (a1)"),
        (&[0x73, 0xc0, 0xa5, 0x6e], "hsv.d a0, (a1)"),
        (&[0x73, 0x00, 0xb5, 0x16], "sinval.vma a0, a1"),
        (&[0x77, 0x22, 0x81, 0xa2], "vaesem.vv v4, v8"),
        (&[0x57, 0x62, 0x85, 0x32], "vclmul.vx v4, v8, a0"),
    ];
    for (bytes, want) in cases {
        let ins = disassemble(Arch::Riscv64, bytes, 0x1000);
        assert_eq!(ins.len(), 1, "{want}");
        assert_eq!(ins[0].text, *want);
        assert_eq!(ins[0].len as usize, bytes.len());
    }
    // An opcode kept free for custom extensions: Invalid, four bytes long.
    let v = disassemble(Arch::Riscv64, &[0x0b, 0x00, 0x00, 0x00], 0);
    assert_eq!(v[0].kind, InsnKind::Invalid);
}

/// Everything but the vector extension: all compressed instructions and the opcodes
/// the scalar extensions of the RVA23 profile live in. A few encodings of every
/// mnemonic, and a sample of the words that are no instruction
/// (`tests/fixtures/build.sh rvx`).
#[test]
fn riscv_rva23_matches_objdump() {
    let path = format!("{}/tests/fixtures/rvx.objdump", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).expect("rvx.objdump");
    let (mut n, mut unknown) = (0, 0);
    let mut names = std::collections::HashSet::new();
    for line in text.lines() {
        let f: Vec<&str> = line.splitn(3, '\t').collect();
        assert_eq!(f.len(), 3, "{line}");
        let addr = u64::from_str_radix(f[0], 16).expect("address");
        let w = u32::from_str_radix(f[1], 16).expect("hex word");
        let len = f[1].len() / 2;
        let ins = rv::decode(&w.to_le_bytes()[..len]).expect("whole instruction");
        assert_eq!(rv::format(&ins, addr, Style::NoAlias), f[2], "word {}", f[1]);
        assert_eq!(ins.len as usize, len, "word {}", f[1]);
        n += 1;
        unknown += (f[2] == "<unknown>") as usize;
        names.insert(f[2].split(' ').next().unwrap_or("").to_string());
    }
    assert!(n > 1000 && unknown > 300 && names.len() > 350, "{n} {unknown} {}", names.len());
    // What the profile adds is among them.
    for m in ["sh2add.uw", "cpop", "bexti", "czero.nez", "c.zext.b", "c.mop.3", "fli.d", "fcvt.s.h", "cbo.zero", "wrs.nto"] {
        assert!(names.contains(m), "{m}");
    }
    // And what it leaves optional (Zbc, Zfh, Zabha, Zacas, Zfbfmin, Zicfiss), and what
    // the supervisor profile requires (H, Svinval).
    for m in [
        "clmulr", "fmadd.h", "fli.h", "fcvt.lu.h", "amomaxu.b", "amocas.h", "amocas.q.aqrl", "fcvt.s.bf16",
        "ssamoswap.w", "hlvx.wu", "hsv.b", "hfence.gvma", "sinval.vma", "sfence.inval.ir", "hinval.vvma",
    ] {
        assert!(names.contains(m), "{m}");
    }
}

/// The vector extension: every mnemonic, a few encodings of each, and a sample of the
/// words in its opcodes that are no instruction (`tests/fixtures/build.sh rvv`).
#[test]
fn riscv_vector_matches_objdump() {
    let path = format!("{}/tests/fixtures/rvv.objdump", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).expect("rvv.objdump");
    let (mut n, mut unknown) = (0, 0);
    let mut names = std::collections::HashSet::new();
    for line in text.lines() {
        let (word, want) = line.split_once('\t').expect("word and text");
        let w = u32::from_str_radix(word, 16).expect("hex word");
        let ins = rv::decode(&w.to_le_bytes()).expect("four bytes");
        assert_eq!(rv::format(&ins, 0, Style::NoAlias), want, "word {word}");
        assert_eq!(ins.len, 4);
        n += 1;
        unknown += (want == "<unknown>") as usize;
        names.insert(want.split(' ').next().unwrap_or("").to_string());
    }
    assert!(n > 2500 && unknown > 500 && names.len() > 600, "{n} {unknown} {}", names.len());
    // Among them what the profile leaves optional: cryptography, carry-less
    // multiplication and the other sixteen-bit float format.
    for m in [
        "vaesz.vs", "vaeskf2.vi", "vsha2cl.vv", "vghsh.vv", "vgmul.vv", "vsm4r.vs", "vsm3c.vi", "vclmulh.vx",
        "vfwmaccbf16.vf", "vfncvtbf16.f.f.w", "vfwcvtbf16.f.f.v",
    ] {
        assert!(names.contains(m), "{m}");
    }
}

#[test]
fn truncated_tail_is_one_invalid_entry() {
    // mov rax, imm64 cut short; 4-byte RISC-V instruction cut short.
    let x = disassemble(Arch::X86_64, &[0x90, 0x48, 0xb8, 0x01, 0x02], 0x10);
    assert_eq!(x.len(), 2);
    assert_eq!(
        (x[1].addr, x[1].len, x[1].kind),
        (0x11, 4, InsnKind::Invalid)
    );
    let r = disassemble(Arch::Riscv64, &[0x82, 0x80, 0x13, 0x05, 0x15], 0x10);
    assert_eq!(r.len(), 2);
    assert_eq!(
        (r[1].addr, r[1].len, r[1].kind),
        (0x12, 3, InsnKind::Invalid)
    );
    // An undecodable x86 byte is one entry of length one.
    let b = disassemble(Arch::X86_64, &[0x06, 0xc3], 0);
    assert_eq!((b[0].len, b[0].kind), (1, InsnKind::Invalid));
    assert_eq!(b[1].kind, InsnKind::Ret);
}
