//! ELF loading helpers shared by the integration tests and `examples/dec.rs`.
//! Symbol table only; no DWARF.
#![allow(dead_code)]

use abyss_decomp::{
    Arch, Context, Field, FrameBase, FunctionInfo, Place, Signature, Type, TypeId, TypeTable, Var,
    VarLoc,
};
use object::{Object, ObjectSection, ObjectSymbol, RelocationTarget, SectionKind, SymbolKind};
use std::collections::HashMap;

pub struct Func {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// RISC-V: marked as taking or returning vectors (`STO_RISCV_VARIANT_CC`).
    pub variant_cc: bool,
}

struct Sect {
    name: String,
    addr: u64,
    data: Vec<u8>,
    exec: bool,
}

pub struct Image {
    pub arch: Arch,
    pub funcs: Vec<Func>,
    /// (address, size, name) of every named symbol, sorted by address.
    syms: Vec<(u64, u64, String)>,
    exact: HashMap<u64, String>,
    sects: Vec<Sect>,
    pub lines: HashMap<u64, u32>,
    pub sigs: HashMap<u64, Signature>,
}

impl Image {
    pub fn load(path: &str) -> Result<Image, String> {
        let data = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        Image::parse(&data)
    }

    pub fn parse(data: &[u8]) -> Result<Image, String> {
        let f = object::File::parse(data).map_err(|e| e.to_string())?;
        let arch = match f.architecture() {
            object::Architecture::X86_64 => Arch::X86_64,
            object::Architecture::Riscv64 => Arch::Riscv64,
            a => return Err(format!("unsupported architecture {a:?}")),
        };
        let mut sects = Vec::new();
        for s in f.sections() {
            let kind = s.kind();
            if !matches!(
                kind,
                SectionKind::Text
                    | SectionKind::Data
                    | SectionKind::ReadOnlyData
                    | SectionKind::ReadOnlyString
            ) && s
                .name()
                .map(|n| !n.starts_with(".data.rel.ro") && n != ".got" && n != ".got.plt")
                .unwrap_or(true)
            {
                continue;
            }
            if s.address() == 0 {
                continue;
            }
            if let Ok(d) = s.data() {
                if !d.is_empty() {
                    sects.push(Sect {
                        name: s.name().unwrap_or("").to_string(),
                        addr: s.address(),
                        data: d.to_vec(),
                        exec: kind == SectionKind::Text,
                    });
                }
            }
        }
        sects.sort_by_key(|s| s.addr);
        let mut funcs = Vec::new();
        let mut syms = Vec::new();
        let mut exact = HashMap::new();
        for s in f.symbols() {
            let name = match s.name() {
                Ok(n) if !n.is_empty() => n,
                _ => continue,
            };
            if name.starts_with('$') || name.starts_with(".L") {
                continue;
            }
            if s.is_undefined() || s.address() == 0 {
                continue;
            }
            match s.kind() {
                SymbolKind::Text => {
                    if s.size() > 0 {
                        let variant_cc = matches!(
                            s.flags(),
                            object::SymbolFlags::Elf { st_other, .. } if st_other.0 & 0x80 != 0
                        );
                        funcs.push(Func {
                            name: name.to_string(),
                            addr: s.address(),
                            size: s.size(),
                            variant_cc,
                        });
                    }
                }
                SymbolKind::Data | SymbolKind::Unknown => {}
                _ => continue,
            }
            syms.push((s.address(), s.size(), name.to_string()));
            exact.entry(s.address()).or_insert_with(|| name.to_string());
        }
        // PLT stubs: entry i of .plt (after the header) belongs to relocation i of .rela.plt.
        if let Some(plt) = f.section_by_name(".plt") {
            let (hdr, ent) = match arch {
                Arch::X86_64 => (16u64, 16u64),
                Arch::Riscv64 => (32u64, 16u64),
            };
            if let Some(rel) = f.dynamic_relocations() {
                let dynsyms: Vec<String> = f
                    .dynamic_symbols()
                    .map(|s| s.name().unwrap_or("").to_string())
                    .collect();
                let mut k = 0u64;
                for (_, r) in rel {
                    // Only JUMP_SLOT relocations describe PLT entries.
                    let is_jump_slot = match r.flags() {
                        object::RelocationFlags::Elf { r_type } => {
                            (r_type.0 == 7 && arch == Arch::X86_64)
                                || (r_type.0 == 5 && arch == Arch::Riscv64)
                        }
                        _ => false,
                    };
                    if !is_jump_slot {
                        continue;
                    }
                    if let RelocationTarget::Symbol(idx) = r.target() {
                        // dynamic_symbols() skips the null symbol at index 0
                        if let Some(n) = idx.0.checked_sub(1).and_then(|i| dynsyms.get(i)) {
                            let a = plt.address() + hdr + k * ent;
                            exact.insert(a, n.clone());
                            syms.push((a, ent, format!("{n}@plt")));
                        }
                    }
                    k += 1;
                }
            }
        }
        syms.sort();
        funcs.sort_by_key(|f| f.addr);
        funcs.dedup_by_key(|f| f.addr);
        Ok(Image {
            arch,
            funcs,
            syms,
            exact,
            sects,
            lines: HashMap::new(),
            sigs: HashMap::new(),
        })
    }

    pub fn func(&self, name: &str) -> Option<&Func> {
        self.funcs.iter().find(|f| f.name == name)
    }

    pub fn bytes(&self, addr: u64, len: usize) -> Option<&[u8]> {
        let i = self.sects.partition_point(|s| s.addr <= addr);
        let s = self.sects.get(i.checked_sub(1)?)?;
        let off = (addr - s.addr) as usize;
        s.data.get(off..off.checked_add(len)?)
    }

    pub fn code(&self, f: &Func) -> &[u8] {
        self.bytes(f.addr, f.size as usize).unwrap_or(&[])
    }

    /// One section by name as (address, bytes).
    pub fn section(&self, name: &str) -> Option<(u64, &[u8])> {
        self.sects
            .iter()
            .find(|s| s.name == name)
            .map(|s| (s.addr, &s.data[..]))
    }

    /// Executable sections as (address, bytes).
    pub fn text_sections(&self) -> Vec<(u64, &[u8])> {
        self.sects
            .iter()
            .filter(|s| s.exec)
            .map(|s| (s.addr, &s.data[..]))
            .collect()
    }
}

impl Context for Image {
    fn symbol_at(&self, addr: u64) -> Option<String> {
        self.exact.get(&addr).cloned()
    }
    fn symbol_containing(&self, addr: u64) -> Option<(String, u64)> {
        let i = self.syms.partition_point(|s| s.0 <= addr);
        // Walk back over a few candidates: zero-sized symbols only match exactly.
        for s in self.syms[..i].iter().rev().take(8) {
            if addr == s.0 || addr < s.0 + s.1 {
                return Some((s.2.clone(), addr - s.0));
            }
        }
        None
    }
    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        self.bytes(addr, len).map(|b| b.to_vec())
    }
    fn signature_at(&self, addr: u64) -> Option<Signature> {
        self.sigs.get(&addr).cloned()
    }
    fn line_at(&self, addr: u64) -> Option<u32> {
        self.lines.get(&addr).copied()
    }
    fn vector_call_at(&self, addr: u64) -> Option<bool> {
        if self.arch != Arch::Riscv64 {
            return None;
        }
        self.funcs.iter().find(|f| f.addr == addr).map(|f| f.variant_cc)
    }
}

// ------------------------------------------------------------------ debug info of the fixtures

/// The types of quality.c, as `abyss-elf` would hand them over.
pub struct Types {
    pub t: TypeTable,
    pub int: TypeId,
    pub long: TypeId,
    pub double: TypeId,
    pub pt_ptr: TypeId,
    pub cpt_ptr: TypeId,
    pub cnode_ptr: TypeId,
    pub int8: TypeId,
    pub cchar_ptr: TypeId,
    pub void: TypeId,
}

pub fn types() -> Types {
    let mut t = TypeTable::default();
    let void = t.add(Type::Void);
    let int = t.add(Type::Int {
        name: "int".into(),
        size: 4,
        signed: true,
    });
    let long = t.add(Type::Int {
        name: "long".into(),
        size: 8,
        signed: true,
    });
    let chr = t.add(Type::Int {
        name: "char".into(),
        size: 1,
        signed: true,
    });
    let double = t.add(Type::Float {
        name: "double".into(),
        size: 8,
    });
    let pt = t.add(Type::Struct {
        name: "pt".into(),
        size: 8,
        fields: vec![
            Field {
                name: "x".into(),
                offset: 0,
                ty: int,
            },
            Field {
                name: "y".into(),
                offset: 4,
                ty: int,
            },
        ],
        is_union: false,
    });
    let pt_ptr = t.add(Type::Pointer { to: pt });
    let cpt = t.add(Type::Qualified {
        qualifier: "const".into(),
        to: pt,
    });
    let cpt_ptr = t.add(Type::Pointer { to: cpt });
    // struct node { struct node *next; long val; char tag; } is self-referential.
    let node = t.add(Type::Unknown);
    let node_ptr = t.add(Type::Pointer { to: node });
    t.types[node as usize] = Type::Struct {
        name: "node".into(),
        size: 24,
        fields: vec![
            Field {
                name: "next".into(),
                offset: 0,
                ty: node_ptr,
            },
            Field {
                name: "val".into(),
                offset: 8,
                ty: long,
            },
            Field {
                name: "tag".into(),
                offset: 16,
                ty: chr,
            },
        ],
        is_union: false,
    };
    let cnode = t.add(Type::Qualified {
        qualifier: "const".into(),
        to: node,
    });
    let cnode_ptr = t.add(Type::Pointer { to: cnode });
    let int8 = t.add(Type::Array {
        elem: int,
        count: Some(8),
    });
    let cchar = t.add(Type::Qualified {
        qualifier: "const".into(),
        to: chr,
    });
    let cchar_ptr = t.add(Type::Pointer { to: cchar });
    Types {
        t,
        int,
        long,
        double,
        pt_ptr,
        cpt_ptr,
        cnode_ptr,
        int8,
        cchar_ptr,
        void,
    }
}

pub fn var(name: &str, ty: TypeId, locs: &[(Option<(u64, u64)>, Place)]) -> Var {
    Var {
        name: name.into(),
        ty: Some(ty),
        locs: locs
            .iter()
            .map(|(r, p)| VarLoc {
                range: *r,
                place: *p,
            })
            .collect(),
    }
}

pub fn whole(p: Place) -> [(Option<(u64, u64)>, Place); 1] {
    [(None, p)]
}

pub fn func(
    name: &str,
    ret: TypeId,
    fb: FrameBase,
    params: Vec<Var>,
    locals: Vec<Var>,
) -> FunctionInfo {
    FunctionInfo {
        name: name.into(),
        ret: Some(ret),
        params,
        locals,
        variadic: false,
        frame_base: fb,
    }
}

/// Hand-copied from `llvm-dwarfdump --debug-info` on the fixtures (see build.sh).
/// Entries whose location is a constant or an entry value (`DW_OP_stack_value`) have
/// no `Place` and are left out, as the real converter would.
pub fn debug_info(fixture: &str, name: &str, ty: &Types) -> FunctionInfo {
    use Place::*;
    let r = |a: u64, b: u64| Some((a, b));
    match (fixture, name) {
        ("q_x86_O2", "sum_pts") => func(
            "sum_pts",
            ty.int,
            FrameBase::Reg(6),
            vec![
                var("p", ty.cpt_ptr, &whole(Reg(5))),
                var(
                    "n",
                    ty.int,
                    &[
                        (r(0x1210, 0x121e), Reg(4)),
                        (r(0x121e, 0x1234), Reg(2)),
                        (r(0x1234, 0x1238), Reg(4)),
                    ],
                ),
            ],
            vec![
                var("s", ty.int, &[(r(0x121e, 0x1234), Reg(0))]),
                var("i", ty.int, &[(r(0x121e, 0x1232), Reg(1))]),
            ],
        ),
        ("q_x86_O2", "list_sum") => func(
            "list_sum",
            ty.long,
            FrameBase::Reg(6),
            vec![var("n", ty.cnode_ptr, &whole(Reg(5)))],
            vec![var("s", ty.long, &[(r(0x155d, 0x1576), Reg(0))])],
        ),
        ("q_x86_O2", "set_pt") => func(
            "set_pt",
            ty.void,
            FrameBase::Reg(6),
            vec![
                var("p", ty.pt_ptr, &whole(Reg(5))),
                var("x", ty.int, &whole(Reg(4))),
                var("y", ty.int, &whole(Reg(1))),
            ],
            vec![],
        ),
        ("q_x86_O2", "dense_switch") => func(
            "dense_switch",
            ty.int,
            FrameBase::Reg(6),
            vec![
                var(
                    "k",
                    ty.int,
                    &[
                        (r(0x1470, 0x1496), Reg(5)),
                        (r(0x149f, 0x14bc), Reg(5)),
                        (r(0x14c6, 0x14cd), Reg(5)),
                        (r(0x14d6, 0x14dd), Reg(5)),
                        (r(0x14e6, 0x14e8), Reg(5)),
                    ],
                ),
                var(
                    "v",
                    ty.int,
                    &[
                        (r(0x1470, 0x148f), Reg(4)),
                        (r(0x148f, 0x149d), Reg(3)),
                        (r(0x149f, 0x14a8), Reg(3)),
                        (r(0x14a8, 0x14aa), Reg(4)),
                        (r(0x14aa, 0x14b3), Reg(3)),
                        (r(0x14b3, 0x14b5), Reg(4)),
                        (r(0x14b5, 0x14c4), Reg(3)),
                        (r(0x14c6, 0x14d4), Reg(3)),
                        (r(0x14d6, 0x14e4), Reg(3)),
                        (r(0x14e6, 0x14e8), Reg(4)),
                    ],
                ),
            ],
            vec![],
        ),
        ("q_x86_O0", "sum_pts") => func(
            "sum_pts",
            ty.int,
            FrameBase::Reg(6),
            vec![
                var("p", ty.cpt_ptr, &whole(FrameOffset(-8))),
                var("n", ty.int, &whole(FrameOffset(-12))),
            ],
            vec![
                var("s", ty.int, &whole(FrameOffset(-16))),
                var("i", ty.int, &whole(FrameOffset(-20))),
            ],
        ),
        ("q_x86_O0", "set_pt") => func(
            "set_pt",
            ty.void,
            FrameBase::Reg(6),
            vec![
                var("p", ty.pt_ptr, &whole(FrameOffset(-8))),
                var("x", ty.int, &whole(FrameOffset(-12))),
                var("y", ty.int, &whole(FrameOffset(-16))),
            ],
            vec![],
        ),
        ("q_x86_O0", "local_array") => func(
            "local_array",
            ty.int,
            FrameBase::Reg(6),
            vec![var("n", ty.int, &whole(FrameOffset(-4)))],
            vec![
                var("a", ty.int8, &whole(FrameOffset(-48))),
                var("s", ty.int, &whole(FrameOffset(-56))),
                var("i", ty.int, &whole(FrameOffset(-52))),
                var("i", ty.int, &whole(FrameOffset(-60))),
            ],
        ),
        ("q_rv_O2", "sum_pts") => func(
            "sum_pts",
            ty.int,
            FrameBase::Reg(2),
            vec![
                var(
                    "p",
                    ty.cpt_ptr,
                    &[
                        (r(0x718, 0x71e), Reg(10)),
                        (r(0x71e, 0x722), Reg(12)),
                        (r(0x73a, 0x73c), Reg(10)),
                    ],
                ),
                var(
                    "n",
                    ty.int,
                    &[(r(0x718, 0x724), Reg(11)), (r(0x73a, 0x73e), Reg(11))],
                ),
            ],
            vec![
                var("s", ty.int, &[(r(0x726, 0x73a), Reg(10))]),
                var("i", ty.int, &[]),
            ],
        ),
        ("q_rv_O2", "list_sum") => func(
            "list_sum",
            ty.long,
            FrameBase::Reg(2),
            vec![var(
                "n",
                ty.cnode_ptr,
                &[(r(0x8a2, 0x8a8), Reg(10)), (r(0x8aa, 0x8ba), Reg(10))],
            )],
            vec![var("s", ty.long, &[(r(0x8aa, 0x8ba), Reg(11))])],
        ),
        ("q_rv_O2", "set_pt") => func(
            "set_pt",
            ty.void,
            FrameBase::Reg(2),
            vec![
                var("p", ty.pt_ptr, &whole(Reg(10))),
                var("x", ty.int, &whole(Reg(11))),
                var("y", ty.int, &whole(Reg(12))),
            ],
            vec![],
        ),
        ("q_rv_O2", "dense_switch") => func(
            "dense_switch",
            ty.int,
            FrameBase::Reg(2),
            vec![
                var(
                    "k",
                    ty.int,
                    &[(r(0x7cc, 0x7e0), Reg(10)), (r(0x862, 0x864), Reg(10))],
                ),
                var(
                    "v",
                    ty.int,
                    &[
                        (r(0x7ce, 0x7da), Reg(11)),
                        (r(0x7da, 0x85e), Reg(8)),
                        (r(0x862, 0x866), Reg(11)),
                    ],
                ),
            ],
            vec![],
        ),
        ("q_rv_O0", "sum_pts") => func(
            "sum_pts",
            ty.int,
            FrameBase::Reg(8),
            vec![
                var("p", ty.cpt_ptr, &whole(RegOffset(2, 24))),
                var("n", ty.int, &whole(RegOffset(2, 20))),
            ],
            vec![
                var("s", ty.int, &whole(RegOffset(2, 16))),
                var("i", ty.int, &whole(RegOffset(2, 12))),
            ],
        ),
        ("q_rv_O0", "set_pt") => func(
            "set_pt",
            ty.void,
            FrameBase::Reg(8),
            vec![
                var("p", ty.pt_ptr, &whole(RegOffset(2, 8))),
                var("x", ty.int, &whole(RegOffset(2, 4))),
                var("y", ty.int, &whole(RegOffset(2, 0))),
            ],
            vec![],
        ),
        ("q_rv_O0", "local_array") => func(
            "local_array",
            ty.int,
            FrameBase::Reg(8),
            vec![var("n", ty.int, &whole(RegOffset(2, 60)))],
            vec![
                var("a", ty.int8, &whole(RegOffset(2, 28))),
                var("s", ty.int, &whole(RegOffset(2, 20))),
                var("i", ty.int, &whole(RegOffset(2, 24))),
                var("i", ty.int, &whole(RegOffset(2, 16))),
            ],
        ),
        _ => panic!("no hand-written debug info for {fixture}:{name}"),
    }
}

pub const WITH_INFO: [(&str, &str); 14] = [
    ("q_x86_O2", "sum_pts"),
    ("q_x86_O2", "list_sum"),
    ("q_x86_O2", "set_pt"),
    ("q_x86_O2", "dense_switch"),
    ("q_x86_O0", "sum_pts"),
    ("q_x86_O0", "set_pt"),
    ("q_x86_O0", "local_array"),
    ("q_rv_O2", "sum_pts"),
    ("q_rv_O2", "list_sum"),
    ("q_rv_O2", "set_pt"),
    ("q_rv_O2", "dense_switch"),
    ("q_rv_O0", "sum_pts"),
    ("q_rv_O0", "set_pt"),
    ("q_rv_O0", "local_array"),
];
