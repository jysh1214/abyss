//! abyss-elf: everything abyss reads straight from an ELF file -- headers, symbols, PLT
//! stubs, stack sizes and (in [`dwarf`]) the debug information.

pub mod dwarf;

use abyss_decomp::Arch;
use anyhow::{anyhow, bail, Context, Result};
use object::read::elf::ElfFile64;
use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub use dwarf::{DebugInfo, DwFunction, InlineSite, LineRange};

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub exec: bool,
}

#[derive(Debug, Clone)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub offset: u64,
    pub filesz: u64,
    pub exec: bool,
}

#[derive(Debug, Clone)]
pub struct Symbol {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub is_func: bool,
    pub is_local: bool,
    /// RISC-V: the function is marked as using the variant of the calling convention
    /// that passes arguments or results in vector registers (`STO_RISCV_VARIANT_CC`).
    pub variant_cc: bool,
}

/// `STO_RISCV_VARIANT_CC` in the `st_other` field of a symbol.
const STO_RISCV_VARIANT_CC: u8 = 0x80;

fn is_variant_cc(sym: &object::Symbol) -> bool {
    matches!(sym.flags(), object::SymbolFlags::Elf { st_other, .. } if st_other.0 & STO_RISCV_VARIANT_CC != 0)
}

/// One loaded ELF file.
pub struct Image {
    pub path: PathBuf,
    pub arch: Arch,
    /// Hex GNU build id, or `fnv-<hash of the file>` when the linker wrote none.
    pub build_id: String,
    /// Executable (including PIE) as opposed to a shared library.
    pub is_exe: bool,
    pub is_static: bool,
    pub is_pie: bool,
    pub has_dwarf: bool,
    pub entry: u64,
    pub sections: Vec<Section>,
    pub segments: Vec<Segment>,
    /// Function symbols, sorted by address, one per address.
    pub functions: Vec<Symbol>,
    /// Data symbols, sorted by address.
    pub objects: Vec<Symbol>,
    /// PLT stub address -> imported function name.
    pub plt: HashMap<u64, String>,
    /// RISC-V: the PLT stubs of imported functions that take or return vectors.
    pub plt_variant_cc: std::collections::HashSet<u64>,
    data: Vec<u8>,
    /// Function start -> whether it can return, as far as it has been asked.
    returns: std::sync::Mutex<HashMap<u64, bool>>,
}

pub fn arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86_64",
        Arch::Riscv64 => "riscv64",
    }
}

/// True if the file starts with the ELF magic. Used to skip non-ELF link outputs.
pub fn is_elf(path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 4];
    std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut magic)).is_ok() && magic == *b"\x7fELF"
}

/// Absolute, lexically normalized path (`.` and `..` removed, no symlink resolution).
/// The compiler plugin normalizes the same way, which is what lets facts join on file.
pub fn normalize_path(dir: &str, name: &str) -> String {
    let joined = if name.starts_with('/') || dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    let body = parts.join("/");
    if joined.starts_with('/') {
        format!("/{body}")
    } else {
        body
    }
}

/// Demangle an Itanium C++ name; anything else is returned unchanged.
pub fn demangle(name: &str) -> String {
    if name.starts_with("_Z") {
        if let Ok(sym) = cpp_demangle::Symbol::new(name) {
            if let Ok(s) = sym.demangle() {
                return s;
            }
        }
    }
    name.to_string()
}

fn fnv_hex(data: &[u8]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

impl Image {
    pub fn load(path: &Path) -> Result<Image> {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let file = object::File::parse(&*data).with_context(|| format!("{} is not an object file", path.display()))?;
        let arch = match file.architecture() {
            object::Architecture::X86_64 => Arch::X86_64,
            object::Architecture::Riscv64 => Arch::Riscv64,
            other => bail!("{}: unsupported architecture {other:?} (x86-64 and riscv64 only)", path.display()),
        };
        if !matches!(file.format(), object::BinaryFormat::Elf) {
            bail!("{}: not an ELF file", path.display());
        }

        let sections: Vec<Section> = file
            .sections()
            .filter(|s| s.address() != 0 || s.kind() == object::SectionKind::Text)
            .map(|s| Section {
                name: s.name().unwrap_or("").to_string(),
                addr: s.address(),
                size: s.size(),
                exec: s.kind() == object::SectionKind::Text,
            })
            .collect();
        let segments: Vec<Segment> = file
            .segments()
            .map(|s| {
                let (offset, filesz) = s.file_range();
                let exec = match s.flags() {
                    object::SegmentFlags::Elf { p_flags, .. } => (p_flags & object::elf::PF_X).0 != 0,
                    _ => false,
                };
                Segment { vaddr: s.address(), memsz: s.size(), offset, filesz, exec }
            })
            .collect();

        let has_interp = file.section_by_name(".interp").is_some();
        let (mut pie_flag, mut has_soname, mut has_needed) = (false, false, false);
        if let Some(dynamic) = file.section_by_name(".dynamic") {
            if let Ok(bytes) = dynamic.data() {
                for entry in bytes.chunks_exact(16) {
                    let tag = u64::from_le_bytes(entry[0..8].try_into().unwrap());
                    let val = u64::from_le_bytes(entry[8..16].try_into().unwrap());
                    match tag {
                        0x6fff_fffb => pie_flag |= val & 0x0800_0000 != 0, // DT_FLAGS_1 / DF_1_PIE
                        14 => has_soname = true,                            // DT_SONAME
                        1 => has_needed = true,                             // DT_NEEDED
                        _ => {}
                    }
                }
            }
        }
        let is_dyn = file.kind() == object::ObjectKind::Dynamic;
        let is_exe = !is_dyn || has_interp || pie_flag || (!has_soname && file.entry() != 0);
        let is_pie = is_dyn && is_exe;
        let is_static = is_exe && !has_interp && !has_needed;

        let build_id = match file.build_id() {
            Ok(Some(id)) if !id.is_empty() => id.iter().map(|b| format!("{b:02x}")).collect(),
            _ => format!("fnv-{}", fnv_hex(&data)),
        };
        let has_dwarf = file.section_by_name(".debug_info").map(|s| s.size() > 0).unwrap_or(false);

        let (functions, objects) = collect_symbols(&file, &sections);
        let plt = collect_plt(&file, arch);
        let mut plt_variant_cc = std::collections::HashSet::new();
        if arch == Arch::Riscv64 {
            let marked: std::collections::HashSet<&str> = file
                .dynamic_symbols()
                .filter(is_variant_cc)
                .filter_map(|s| s.name().ok())
                .collect();
            plt_variant_cc = plt.iter().filter(|(_, name)| marked.contains(name.as_str())).map(|(a, _)| *a).collect();
        }

        let entry = file.entry();
        drop(file);
        Ok(Image {
            path: path.to_path_buf(),
            arch,
            build_id,
            is_exe,
            is_static,
            is_pie,
            has_dwarf,
            entry,
            sections,
            segments,
            functions,
            objects,
            plt,
            plt_variant_cc,
            data,
            returns: std::sync::Mutex::new(HashMap::new()),
        })
    }

    /// Whether the function that starts at `addr` can return to its caller, judged from
    /// its code (see [`abyss_decomp::can_return`]) and remembered. `None` if no function
    /// starts there or its code is not in the file.
    pub fn returns_at(&self, addr: u64, ctx: &dyn abyss_decomp::Context) -> Option<bool> {
        /// Larger functions are taken to return without being looked at.
        const MAX_BYTES: u64 = 1 << 20;
        if let Some(known) = self.returns.lock().ok()?.get(&addr) {
            return Some(*known);
        }
        let f = self.function_at(addr)?;
        if f.size == 0 || f.size > MAX_BYTES {
            return None;
        }
        let code = self.read(f.addr, f.size as usize)?;
        // While this one is being looked at it counts as returning: functions that
        // call or jump to each other must not wait for each other's answer.
        self.returns.lock().ok()?.insert(addr, true);
        let answer = abyss_decomp::can_return(self.arch, code, f.addr, ctx);
        self.returns.lock().ok()?.insert(addr, answer);
        Some(answer)
    }

    pub fn text_size(&self) -> u64 {
        self.sections.iter().filter(|s| s.exec).map(|s| s.size).sum()
    }

    pub fn is_code(&self, addr: u64) -> bool {
        self.sections.iter().any(|s| s.exec && addr >= s.addr && addr < s.addr + s.size)
    }

    /// `len` bytes at virtual address `addr`, if they are backed by file data.
    pub fn read(&self, addr: u64, len: usize) -> Option<&[u8]> {
        for seg in &self.segments {
            if addr >= seg.vaddr && addr.checked_add(len as u64)? <= seg.vaddr + seg.filesz {
                let start = (seg.offset + (addr - seg.vaddr)) as usize;
                return self.data.get(start..start + len);
            }
        }
        None
    }

    /// Map an offset in the file to the virtual address it is loaded at.
    pub fn offset_to_vaddr(&self, offset: u64) -> Option<u64> {
        self.segments
            .iter()
            .find(|s| offset >= s.offset && offset < s.offset + s.filesz.max(1))
            .map(|s| s.vaddr + (offset - s.offset))
    }

    /// The lowest virtual address of any loadable segment (the link-time image base).
    pub fn image_base(&self) -> u64 {
        self.segments.iter().filter(|s| s.memsz > 0).map(|s| s.vaddr - s.vaddr % 0x1000).min().unwrap_or(0)
    }

    /// Load bias (run-time address minus address in the file) of this image, given the
    /// first address GDB lists for it as a loaded library. Current GDB reports the start of
    /// the whole mapping; older versions reported the start of `.text`. The bias is a
    /// multiple of the page size, which tells the two apart.
    pub fn bias_from_range_start(&self, from: u64) -> u64 {
        let by_mapping = from.wrapping_sub(self.image_base());
        if by_mapping % 0x1000 == 0 {
            return by_mapping;
        }
        let text = self.sections.iter().find(|s| s.name == ".text").map(|s| s.addr).unwrap_or(0);
        from.wrapping_sub(text)
    }

    pub fn function_at(&self, addr: u64) -> Option<&Symbol> {
        let i = self.functions.partition_point(|s| s.addr <= addr);
        let s = self.functions.get(i.checked_sub(1)?)?;
        (s.addr == addr).then_some(s)
    }

    pub fn function_containing(&self, addr: u64) -> Option<&Symbol> {
        let i = self.functions.partition_point(|s| s.addr <= addr);
        let s = self.functions.get(i.checked_sub(1)?)?;
        (addr < s.addr + s.size.max(1)).then_some(s)
    }

    pub fn object_containing(&self, addr: u64) -> Option<&Symbol> {
        let i = self.objects.partition_point(|s| s.addr <= addr);
        let s = self.objects.get(i.checked_sub(1)?)?;
        (addr < s.addr + s.size.max(1)).then_some(s)
    }

    pub fn find_function(&self, name: &str) -> Option<&Symbol> {
        self.functions.iter().find(|s| s.name == name)
    }

    /// Stack bytes per function address, from the `.stack_sizes` section that
    /// `-fstack-size-section` emits.
    pub fn stack_sizes(&self) -> HashMap<u64, u64> {
        let mut out = HashMap::new();
        let Ok(file) = object::File::parse(&*self.data) else { return out };
        for section in file.sections() {
            if section.name() != Ok(".stack_sizes") {
                continue;
            }
            let Ok(bytes) = section.uncompressed_data() else { continue };
            let mut i = 0usize;
            while i + 8 < bytes.len() {
                let addr = u64::from_le_bytes(bytes[i..i + 8].try_into().unwrap());
                i += 8;
                let (mut value, mut shift) = (0u64, 0u32);
                while i < bytes.len() {
                    let b = bytes[i];
                    i += 1;
                    if shift < 64 {
                        value |= ((b & 0x7f) as u64) << shift;
                    }
                    shift += 7;
                    if b & 0x80 == 0 {
                        break;
                    }
                }
                if addr != 0 {
                    out.insert(addr, value);
                }
            }
        }
        out
    }

    /// Parse the DWARF debug information. Expensive for large binaries; callers that need
    /// it more than once should keep the result.
    pub fn debug(&self) -> Result<DebugInfo> {
        let file = object::File::parse(&*self.data).map_err(|e| anyhow!("{}: {e}", self.path.display()))?;
        dwarf::parse(&file, self)
    }
}

fn collect_symbols(file: &object::File, sections: &[Section]) -> (Vec<Symbol>, Vec<Symbol>) {
    let in_exec = |addr: u64| sections.iter().any(|s| s.exec && addr >= s.addr && addr < s.addr + s.size);
    let mut functions: Vec<Symbol> = Vec::new();
    let mut objects: Vec<Symbol> = Vec::new();
    let mut take = |sym: object::Symbol| {
        let Ok(name) = sym.name() else { return };
        if name.is_empty() || name.starts_with('$') || sym.is_undefined() {
            return;
        }
        let entry = Symbol {
            name: name.to_string(),
            addr: sym.address(),
            size: sym.size(),
            is_func: sym.kind() == object::SymbolKind::Text,
            is_local: sym.is_local(),
            variant_cc: is_variant_cc(&sym),
        };
        match sym.kind() {
            object::SymbolKind::Text if in_exec(entry.addr) => functions.push(entry),
            object::SymbolKind::Data if entry.addr != 0 => objects.push(entry),
            _ => {}
        }
    };
    let mut any = false;
    for sym in file.symbols() {
        any = true;
        take(sym);
    }
    if !any {
        for sym in file.dynamic_symbols() {
            take(sym);
        }
    }

    // One function per address: prefer a global name, then the longer size.
    functions.sort_by(|a, b| a.addr.cmp(&b.addr).then(a.is_local.cmp(&b.is_local)).then(b.size.cmp(&a.size)));
    functions.dedup_by(|later, first| later.addr == first.addr);
    // Assembly symbols often have no size; extend them to the next symbol or section end.
    let n = functions.len();
    for i in 0..n {
        if functions[i].size == 0 {
            let addr = functions[i].addr;
            let section_end = sections
                .iter()
                .find(|s| s.exec && addr >= s.addr && addr < s.addr + s.size)
                .map(|s| s.addr + s.size)
                .unwrap_or(addr);
            let next = if i + 1 < n { functions[i + 1].addr } else { section_end };
            functions[i].size = next.min(section_end).saturating_sub(addr);
        }
    }
    objects.sort_by(|a, b| a.addr.cmp(&b.addr).then(a.is_local.cmp(&b.is_local)));
    objects.dedup_by(|later, first| later.addr == first.addr);
    (functions, objects)
}

/// Resolve PLT stubs to the names of the functions they import. Each stub loads its
/// target from a GOT slot; the dynamic relocation on that slot names the symbol.
fn collect_plt(file: &object::File, arch: Arch) -> HashMap<u64, String> {
    let mut slots: HashMap<u64, String> = HashMap::new();
    if let (Some(relocs), Some(symtab)) = (file.dynamic_relocations(), file.dynamic_symbol_table()) {
        for (addr, reloc) in relocs {
            if let object::RelocationTarget::Symbol(index) = reloc.target() {
                if let Ok(sym) = symtab.symbol_by_index(index) {
                    if let Ok(name) = sym.name() {
                        if !name.is_empty() {
                            slots.insert(addr, name.to_string());
                        }
                    }
                }
            }
        }
    }
    let mut plt = HashMap::new();
    if slots.is_empty() {
        return plt;
    }
    for section in file.sections() {
        let Ok(name) = section.name() else { continue };
        if !name.starts_with(".plt") {
            continue;
        }
        let Ok(bytes) = section.data() else { continue };
        let base = section.address();
        match arch {
            Arch::X86_64 => {
                let entry_size = if name == ".plt.got" && bytes.len() % 16 != 0 { 8 } else { 16 };
                let mut i = 0usize;
                while i + 6 <= bytes.len() {
                    // jmp qword ptr [rip + disp32]
                    if bytes[i] == 0xff && bytes[i + 1] == 0x25 {
                        let disp = i32::from_le_bytes(bytes[i + 2..i + 6].try_into().unwrap()) as i64;
                        let slot = (base + i as u64 + 6).wrapping_add(disp as u64);
                        if let Some(sym) = slots.get(&slot) {
                            let start = base + (i as u64 / entry_size) * entry_size;
                            plt.insert(start, sym.clone());
                        }
                        i += 6;
                    } else {
                        i += 1;
                    }
                }
            }
            Arch::Riscv64 => {
                // 32-byte header, then 16-byte entries: auipc t3, hi; ld t3, lo(t3); jalr; nop
                let mut i = 32usize;
                while i + 8 <= bytes.len() {
                    let auipc = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
                    let load = u32::from_le_bytes(bytes[i + 4..i + 8].try_into().unwrap());
                    if auipc & 0x7f == 0x17 && load & 0x7f == 0x03 {
                        let hi = (auipc & 0xffff_f000) as i32 as i64;
                        let lo = (load as i32 >> 20) as i64;
                        let slot = (base + i as u64).wrapping_add((hi + lo) as u64);
                        if let Some(sym) = slots.get(&slot) {
                            plt.insert(base + i as u64, sym.clone());
                        }
                    }
                    i += 16;
                }
            }
        }
    }
    plt
}

// ---------------------------------------------------------------------------------------
// Glue to the decompiler
// ---------------------------------------------------------------------------------------

/// [`abyss_decomp::Context`] backed by an image and, when available, its debug info.
pub struct ImageContext<'a> {
    pub image: &'a Image,
    pub debug: Option<&'a DebugInfo>,
}

impl abyss_decomp::Context for ImageContext<'_> {
    fn symbol_at(&self, addr: u64) -> Option<String> {
        if let Some(name) = self.image.plt.get(&addr) {
            return Some(name.clone());
        }
        if let Some(f) = self.image.function_at(addr) {
            return Some(demangle(&f.name));
        }
        self.image.object_containing(addr).filter(|o| o.addr == addr).map(|o| o.name.clone())
    }

    fn symbol_containing(&self, addr: u64) -> Option<(String, u64)> {
        if let Some(f) = self.image.function_containing(addr) {
            return Some((demangle(&f.name), addr - f.addr));
        }
        self.image.object_containing(addr).map(|o| (o.name.clone(), addr - o.addr))
    }

    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        self.image.read(addr, len).map(|b| b.to_vec())
    }

    fn signature_at(&self, addr: u64) -> Option<abyss_decomp::Signature> {
        // A function the debug information only names has no known prototype.
        self.debug?.function_at(addr).filter(|f| !f.name_only).map(|f| f.signature())
    }

    fn line_at(&self, addr: u64) -> Option<u32> {
        self.debug?.line_at(addr).map(|l| l.line)
    }

    fn returns_at(&self, addr: u64) -> Option<bool> {
        self.image.returns_at(addr, self)
    }

    fn vector_call_at(&self, addr: u64) -> Option<bool> {
        // The mark is RISC-V's, and only a symbol can carry it.
        if self.image.arch != Arch::Riscv64 {
            return None;
        }
        if self.image.plt.contains_key(&addr) {
            return Some(self.image.plt_variant_cc.contains(&addr));
        }
        self.image.function_at(addr).map(|f| f.variant_cc)
    }
}

/// DWARF register number -> name, for showing variable locations.
pub fn register_name(arch: Arch, reg: u16) -> String {
    const X86: [&str; 17] = [
        "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
        "r15", "rip",
    ];
    const RV: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5", "a6",
        "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
    ];
    const RVF: [&str; 32] = [
        "ft0", "ft1", "ft2", "ft3", "ft4", "ft5", "ft6", "ft7", "fs0", "fs1", "fa0", "fa1", "fa2", "fa3", "fa4",
        "fa5", "fa6", "fa7", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9", "fs10", "fs11", "ft8", "ft9",
        "ft10", "ft11",
    ];
    match arch {
        Arch::X86_64 => match reg {
            0..=16 => X86[reg as usize].to_string(),
            17..=32 => format!("xmm{}", reg - 17),
            _ => format!("r{reg}"),
        },
        Arch::Riscv64 => match reg {
            0..=31 => RV[reg as usize].to_string(),
            32..=63 => RVF[(reg - 32) as usize].to_string(),
            96..=127 => format!("v{}", reg - 96),
            _ => format!("r{reg}"),
        },
    }
}

/// Short text for where a variable lives, e.g. `fp-24`, `reg a0`, `[sp+8]`.
pub fn place_text(arch: Arch, place: abyss_decomp::Place) -> String {
    use abyss_decomp::Place;
    match place {
        Place::Reg(r) => format!("reg {}", register_name(arch, r)),
        Place::FrameOffset(o) => format!("fb{o:+}"),
        Place::RegOffset(r, o) => format!("[{}{o:+}]", register_name(arch, r)),
        Place::CfaOffset(o) => format!("cfa{o:+}"),
        Place::Addr(a) => format!("{a:#x}"),
        Place::FrameOffsetScaled(o, n) => format!("fb{o:+}{n:+}*vlenb"),
        Place::Unknown => "complex".to_string(),
    }
}

/// Summary of a variable's locations for listings.
pub fn var_location_text(arch: Arch, var: &abyss_decomp::Var) -> String {
    if var.locs.is_empty() {
        return "optimized out".to_string();
    }
    let mut seen: Vec<String> = Vec::new();
    for loc in &var.locs {
        let t = place_text(arch, loc.place);
        if !seen.contains(&t) {
            seen.push(t);
        }
    }
    let ranged = var.locs.iter().filter(|l| l.range.is_some()).count();
    let shown = seen.iter().take(3).cloned().collect::<Vec<_>>().join(" | ");
    let extra = if seen.len() > 3 { format!(" | +{}", seen.len() - 3) } else { String::new() };
    if ranged > 0 {
        format!("{shown}{extra} ({ranged} ranges)")
    } else {
        format!("{shown}{extra}")
    }
}

// Keep the ELF64 type reachable for callers that need raw access.
pub type Elf64<'a> = ElfFile64<'a>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_normalize_like_the_plugin() {
        assert_eq!(normalize_path("/a/b", "c.c"), "/a/b/c.c");
        assert_eq!(normalize_path("/a/b", "../c.c"), "/a/c.c");
        assert_eq!(normalize_path("/a/b", "./x/../c.c"), "/a/b/c.c");
        assert_eq!(normalize_path("/a/b", "/abs//d.c"), "/abs/d.c");
    }

    #[test]
    fn demangles_cpp_only() {
        assert_eq!(demangle("_ZN3foo3barEi"), "foo::bar(int)");
        assert_eq!(demangle("main"), "main");
    }
}
