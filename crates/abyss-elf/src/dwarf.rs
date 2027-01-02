//! DWARF -> plain data: concrete functions with their parameters, locals and inlined call
//! sites, the type table, and the line table.

use crate::{normalize_path, Image};
use abyss_decomp::{Field, FrameBase, FunctionInfo, Place, Signature, Type, TypeId, TypeTable, Var, VarLoc};
use anyhow::Result;
use gimli::constants as c;
use gimli::{AttributeValue as AV, Operation};
use object::{Object, ObjectSection};
use std::borrow::Cow;
use std::collections::HashMap;

type Slice<'a> = gimli::EndianSlice<'a, gimli::RunTimeEndian>;
type Unit<'a> = gimli::Unit<Slice<'a>>;
type Entry<'a> = gimli::DebuggingInformationEntry<Slice<'a>>;
type Node<'a, 'abbrev, 'tree> = gimli::EntriesTreeNode<'abbrev, 'tree, Slice<'a>>;

/// `[addr, end)` was generated from `file:line`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineRange {
    pub addr: u64,
    pub end: u64,
    /// Index into [`DebugInfo::files`].
    pub file: u32,
    pub line: u32,
    pub col: u32,
}

#[derive(Debug, Clone)]
pub struct InlineSite {
    pub callee: String,
    pub low: u64,
    pub high: u64,
    pub call_file: Option<String>,
    pub call_line: Option<u32>,
    /// 0 for a call inlined directly into the function, 1 for a call inlined into that, ...
    pub depth: u32,
}

/// A function that exists as machine code.
#[derive(Debug, Clone)]
pub struct DwFunction {
    pub linkage: Option<String>,
    pub low: u64,
    pub high: u64,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// Name, return type, parameters, locals and frame base, in the decompiler's model.
    pub info: FunctionInfo,
    pub inlines: Vec<InlineSite>,
    /// The debug information has this function's name and address range and nothing
    /// else: no declaration line, no return type, no parameters. That is what a build
    /// with line tables only (`-g1`, `-gline-tables-only`; the sanitizer runtimes are
    /// built that way) records for every function, and it must not be read as
    /// `void f(void)`.
    pub name_only: bool,
}

impl DwFunction {
    /// What is known about the function beyond its name, if anything is.
    pub fn known_info(&self) -> Option<&FunctionInfo> {
        (!self.name_only).then_some(&self.info)
    }

    pub fn signature(&self) -> Signature {
        Signature {
            name: self.info.name.clone(),
            ret: self.info.ret,
            params: self.info.params.iter().map(|p| (p.name.clone(), p.ty)).collect(),
            variadic: self.info.variadic,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DebugInfo {
    pub types: TypeTable,
    /// Sorted by `low`, one per start address.
    pub functions: Vec<DwFunction>,
    /// Sorted by `addr`, non-overlapping.
    pub lines: Vec<LineRange>,
    pub files: Vec<String>,
}

impl DebugInfo {
    pub fn function_at(&self, addr: u64) -> Option<&DwFunction> {
        let i = self.functions.partition_point(|f| f.low <= addr);
        let f = self.functions.get(i.checked_sub(1)?)?;
        (f.low == addr).then_some(f)
    }

    pub fn function_containing(&self, addr: u64) -> Option<&DwFunction> {
        let i = self.functions.partition_point(|f| f.low <= addr);
        let f = self.functions.get(i.checked_sub(1)?)?;
        (addr < f.high).then_some(f)
    }

    pub fn line_at(&self, addr: u64) -> Option<&LineRange> {
        let i = self.lines.partition_point(|l| l.addr <= addr);
        let l = self.lines.get(i.checked_sub(1)?)?;
        (addr < l.end).then_some(l)
    }

    pub fn file(&self, index: u32) -> &str {
        self.files.get(index as usize).map(|s| s.as_str()).unwrap_or("")
    }
}

#[derive(Clone, Copy)]
struct DieRef {
    unit: usize,
    offset: gimli::UnitOffset,
}

/// Read-only view of the DWARF sections.
struct Cx<'a, 'b> {
    dwarf: &'b gimli::Dwarf<Slice<'a>>,
    units: &'b [Unit<'a>],
    /// `.debug_info` offset of each unit header, parallel to `units`.
    starts: &'b [usize],
    image: &'b Image,
}

/// Everything being built.
struct St {
    types: TypeTable,
    memo: HashMap<usize, TypeId>,
    void: TypeId,
    files: Vec<String>,
    file_ids: HashMap<String, u32>,
    file_cache: HashMap<(usize, u64), Option<String>>,
}

impl St {
    fn file_id(&mut self, path: &str) -> u32 {
        if let Some(id) = self.file_ids.get(path) {
            return *id;
        }
        let id = self.files.len() as u32;
        self.files.push(path.to_string());
        self.file_ids.insert(path.to_string(), id);
        id
    }
}

pub(crate) fn parse(file: &object::File, image: &Image) -> Result<DebugInfo> {
    let endian = if file.is_little_endian() { gimli::RunTimeEndian::Little } else { gimli::RunTimeEndian::Big };
    let load = |id: gimli::SectionId| -> std::result::Result<Cow<[u8]>, gimli::Error> {
        Ok(match file.section_by_name(id.name()) {
            Some(section) => section.uncompressed_data().unwrap_or(Cow::Borrowed(&[])),
            None => Cow::Borrowed(&[]),
        })
    };
    let sections = gimli::DwarfSections::load(load)?;
    let dwarf = sections.borrow(|section| gimli::EndianSlice::new(section, endian));

    let mut units = Vec::new();
    let mut starts = Vec::new();
    let mut headers = dwarf.units();
    while let Ok(Some(header)) = headers.next() {
        let Some(start) = header.offset().to_debug_info_offset(&header) else { continue };
        if let Ok(unit) = dwarf.unit(header) {
            starts.push(start.0);
            units.push(unit);
        }
    }

    let cx = Cx { dwarf: &dwarf, units: &units, starts: &starts, image };
    let mut types = TypeTable::default();
    let void = types.add(Type::Void);
    let mut st = St {
        types,
        memo: HashMap::new(),
        void,
        files: Vec::new(),
        file_ids: HashMap::new(),
        file_cache: HashMap::new(),
    };

    let mut functions = Vec::new();
    let mut lines = Vec::new();
    for unit_idx in 0..units.len() {
        if let Ok(mut tree) = units[unit_idx].entries_tree(None) {
            if let Ok(root) = tree.root() {
                walk_scope(&cx, &mut st, unit_idx, root, &mut functions, 0);
            }
        }
        collect_lines(&cx, &mut st, unit_idx, &mut lines);
    }

    functions.sort_by_key(|f| f.low);
    functions.dedup_by_key(|f| f.low);
    lines.sort_by_key(|l: &LineRange| (l.addr, l.end));
    let mut merged: Vec<LineRange> = Vec::with_capacity(lines.len());
    for l in lines {
        if let Some(last) = merged.last_mut() {
            if l.addr < last.end {
                continue; // duplicate coverage from another unit
            }
            if last.end == l.addr && last.file == l.file && last.line == l.line {
                last.end = l.end;
                continue;
            }
        }
        merged.push(l);
    }
    Ok(DebugInfo { types: st.types, functions, lines: merged, files: st.files })
}

// ---------------------------------------------------------------------------------------
// Attribute helpers
// ---------------------------------------------------------------------------------------

fn locate(cx: &Cx, global: usize) -> Option<DieRef> {
    let i = cx.starts.partition_point(|s| *s <= global).checked_sub(1)?;
    Some(DieRef { unit: i, offset: gimli::UnitOffset(global - cx.starts[i]) })
}

fn die_ref<'a>(cx: &Cx<'a, '_>, unit: usize, value: &AV<Slice<'a>>) -> Option<DieRef> {
    match value {
        AV::UnitRef(offset) => Some(DieRef { unit, offset: *offset }),
        AV::DebugInfoRef(offset) => locate(cx, offset.0),
        _ => None,
    }
}

fn string<'a>(cx: &Cx<'a, '_>, unit: usize, value: AV<Slice<'a>>) -> Option<String> {
    cx.dwarf.attr_string(&cx.units[unit], value).ok().map(|s| s.to_string_lossy().into_owned())
}

/// Attribute of a DIE, following `DW_AT_abstract_origin` / `DW_AT_specification` when
/// the DIE itself does not carry it. Returns the unit the value was found in, because
/// file indexes and unit-relative references are only meaningful there.
fn attr_through<'a>(cx: &Cx<'a, '_>, start: DieRef, name: gimli::DwAt) -> Option<(usize, AV<Slice<'a>>)> {
    let mut cur = start;
    for _ in 0..8 {
        let entry = cx.units[cur.unit].entry(cur.offset).ok()?;
        if let Some(value) = entry.attr_value(name) {
            return Some((cur.unit, value));
        }
        let next = entry.attr_value(c::DW_AT_abstract_origin).or_else(|| entry.attr_value(c::DW_AT_specification))?;
        cur = die_ref(cx, cur.unit, &next)?;
    }
    None
}

fn name_through(cx: &Cx, start: DieRef, attr: gimli::DwAt) -> Option<String> {
    let (unit, value) = attr_through(cx, start, attr)?;
    string(cx, unit, value)
}

fn file_path(cx: &Cx, st: &mut St, unit_idx: usize, index: u64) -> Option<String> {
    if let Some(hit) = st.file_cache.get(&(unit_idx, index)) {
        return hit.clone();
    }
    let unit = &cx.units[unit_idx];
    let result = (|| {
        let header = unit.line_program.as_ref()?.header();
        let entry = header.file(index)?;
        let name = string(cx, unit_idx, entry.path_name())?;
        let dir = header
            .directory(entry.directory_index())
            .and_then(|d| string(cx, unit_idx, d))
            .unwrap_or_default();
        let comp = unit.comp_dir.as_ref().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
        let dir = if dir.starts_with('/') { dir } else { normalize_path(&comp, &dir) };
        Some(normalize_path(&dir, &name))
    })();
    st.file_cache.insert((unit_idx, index), result.clone());
    result
}

fn file_index(value: &AV<Slice>) -> Option<u64> {
    match value {
        AV::FileIndex(i) => Some(*i),
        other => other.udata_value(),
    }
}

// ---------------------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------------------

fn type_attr<'a>(cx: &Cx<'a, '_>, st: &mut St, unit: usize, entry: &Entry<'a>) -> Option<TypeId> {
    let value = entry.attr_value(c::DW_AT_type)?;
    let target = die_ref(cx, unit, &value)?;
    Some(type_of(cx, st, target, 0))
}

fn type_of(cx: &Cx, st: &mut St, r: DieRef, depth: u32) -> TypeId {
    let key = cx.starts[r.unit] + r.offset.0;
    if let Some(id) = st.memo.get(&key) {
        return *id;
    }
    // Reserve the slot first: self-referential structs point back here.
    let id = st.types.add(Type::Unknown);
    st.memo.insert(key, id);
    if depth > 64 {
        return id;
    }
    let unit = &cx.units[r.unit];
    let Ok(entry) = unit.entry(r.offset) else { return id };
    let name = entry.attr_value(c::DW_AT_name).and_then(|v| string(cx, r.unit, v)).unwrap_or_default();
    let size = entry.attr_value(c::DW_AT_byte_size).and_then(|v| v.udata_value()).unwrap_or(0);
    let inner = |st: &mut St| -> TypeId {
        match entry.attr_value(c::DW_AT_type).and_then(|v| die_ref(cx, r.unit, &v)) {
            Some(target) => type_of(cx, st, target, depth + 1),
            None => st.void,
        }
    };

    let ty = match entry.tag() {
        c::DW_TAG_base_type => {
            let encoding = match entry.attr_value(c::DW_AT_encoding) {
                Some(AV::Encoding(e)) => e,
                _ => c::DW_ATE_signed,
            };
            match encoding {
                c::DW_ATE_boolean => Type::Bool,
                c::DW_ATE_float => Type::Float { name, size: size as u8 },
                c::DW_ATE_signed | c::DW_ATE_signed_char => Type::Int { name, size: size as u8, signed: true },
                _ => Type::Int { name, size: size as u8, signed: false },
            }
        }
        c::DW_TAG_pointer_type
        | c::DW_TAG_reference_type
        | c::DW_TAG_rvalue_reference_type
        | c::DW_TAG_ptr_to_member_type => Type::Pointer { to: inner(st) },
        c::DW_TAG_typedef => Type::Typedef { name, to: inner(st) },
        c::DW_TAG_const_type => Type::Qualified { qualifier: "const".into(), to: inner(st) },
        c::DW_TAG_volatile_type => Type::Qualified { qualifier: "volatile".into(), to: inner(st) },
        c::DW_TAG_restrict_type => {
            // `restrict` says nothing about layout; keep the printed type short.
            let to = inner(st);
            st.types.types[id as usize] = st.types.get(to).clone();
            return id;
        }
        c::DW_TAG_enumeration_type => Type::Enum { name, size: size as u8 },
        c::DW_TAG_subroutine_type => Type::Function,
        c::DW_TAG_unspecified_type => Type::Void,
        c::DW_TAG_structure_type | c::DW_TAG_class_type | c::DW_TAG_union_type => {
            let mut members: Vec<(String, u64, Option<DieRef>)> = Vec::new();
            if let Ok(mut tree) = unit.entries_tree(Some(r.offset)) {
                if let Ok(root) = tree.root() {
                    let mut children = root.children();
                    while let Ok(Some(child)) = children.next() {
                        let e = child.entry();
                        let is_base = e.tag() == c::DW_TAG_inheritance;
                        if e.tag() != c::DW_TAG_member && !is_base {
                            continue;
                        }
                        // Static data members have no offset within the object.
                        let Some(offset) = e.attr_value(c::DW_AT_data_member_location).and_then(|v| v.udata_value())
                        else {
                            if entry.tag() == c::DW_TAG_union_type && !is_base {
                                let n = e.attr_value(c::DW_AT_name).and_then(|v| string(cx, r.unit, v)).unwrap_or_default();
                                let t = e.attr_value(c::DW_AT_type).and_then(|v| die_ref(cx, r.unit, &v));
                                members.push((n, 0, t));
                            }
                            continue;
                        };
                        let n = if is_base {
                            "__base".to_string()
                        } else {
                            e.attr_value(c::DW_AT_name).and_then(|v| string(cx, r.unit, v)).unwrap_or_default()
                        };
                        let t = e.attr_value(c::DW_AT_type).and_then(|v| die_ref(cx, r.unit, &v));
                        members.push((n, offset, t));
                        if members.len() >= 4096 {
                            break;
                        }
                    }
                }
            }
            let fields = members
                .into_iter()
                .map(|(name, offset, target)| Field {
                    name,
                    offset,
                    ty: match target {
                        Some(t) => type_of(cx, st, t, depth + 1),
                        None => st.void,
                    },
                })
                .collect();
            Type::Struct { name, size, fields, is_union: entry.tag() == c::DW_TAG_union_type }
        }
        c::DW_TAG_array_type => {
            let mut dims: Vec<Option<u64>> = Vec::new();
            if let Ok(mut tree) = unit.entries_tree(Some(r.offset)) {
                if let Ok(root) = tree.root() {
                    let mut children = root.children();
                    while let Ok(Some(child)) = children.next() {
                        let e = child.entry();
                        if e.tag() != c::DW_TAG_subrange_type {
                            continue;
                        }
                        let count = e.attr_value(c::DW_AT_count).and_then(|v| v.udata_value()).or_else(|| {
                            e.attr_value(c::DW_AT_upper_bound).and_then(|v| v.udata_value()).map(|u| u.wrapping_add(1))
                        });
                        dims.push(count);
                    }
                }
            }
            if dims.is_empty() {
                dims.push(None);
            }
            // int a[2][3] is an array of 2 arrays of 3 ints: build from the inside out.
            let mut elem = inner(st);
            for count in dims.iter().skip(1).rev() {
                elem = st.types.add(Type::Array { elem, count: *count });
            }
            Type::Array { elem, count: dims[0] }
        }
        _ => Type::Unknown,
    };
    st.types.types[id as usize] = ty;
    id
}

// ---------------------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------------------

fn walk_scope<'a>(cx: &Cx<'a, '_>, st: &mut St, unit_idx: usize, node: Node<'a, '_, '_>, out: &mut Vec<DwFunction>, depth: u32) {
    let mut children = node.children();
    while let Ok(Some(child)) = children.next() {
        match child.entry().tag() {
            c::DW_TAG_subprogram => {
                if let Some(f) = build_function(cx, st, unit_idx, child) {
                    out.push(f);
                }
            }
            c::DW_TAG_namespace | c::DW_TAG_structure_type | c::DW_TAG_class_type | c::DW_TAG_union_type
                if depth < 32 =>
            {
                walk_scope(cx, st, unit_idx, child, out, depth + 1)
            }
            _ => {}
        }
    }
}

fn valid_ranges<'a>(cx: &Cx<'a, '_>, unit_idx: usize, entry: &Entry<'a>) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if let Ok(mut ranges) = cx.dwarf.die_ranges(&cx.units[unit_idx], entry) {
        while let Ok(Some(range)) = ranges.next() {
            // Sections the linker discarded keep their DIEs with address 0 or a tombstone.
            if range.begin < range.end && cx.image.is_code(range.begin) {
                out.push((range.begin, range.end));
            }
            if out.len() >= 64 {
                break;
            }
        }
    }
    out
}

struct Acc {
    params: Vec<Var>,
    locals: Vec<Var>,
    variadic: bool,
    inlines: Vec<InlineSite>,
}

fn build_function<'a>(cx: &Cx<'a, '_>, st: &mut St, unit_idx: usize, node: Node<'a, '_, '_>) -> Option<DwFunction> {
    let (this, ranges, frame_base) = {
        let entry = node.entry();
        let ranges = valid_ranges(cx, unit_idx, entry);
        if ranges.is_empty() {
            return None; // a declaration, or the abstract instance of an inlined function
        }
        let frame_base = match entry.attr_value(c::DW_AT_frame_base) {
            Some(AV::Exprloc(expr)) => match decode_place(expr, cx.units[unit_idx].encoding()) {
                Place::Reg(r) => FrameBase::Reg(r),
                Place::CfaOffset(0) => FrameBase::Cfa,
                _ => FrameBase::Unknown,
            },
            _ => FrameBase::Unknown,
        };
        (DieRef { unit: unit_idx, offset: entry.offset() }, ranges, frame_base)
    };
    let (low, high) = ranges[0];

    let linkage = name_through(cx, this, c::DW_AT_linkage_name);
    let name = name_through(cx, this, c::DW_AT_name)
        .or_else(|| linkage.clone())
        .unwrap_or_else(|| format!("sub_{low:x}"));
    let typed = attr_through(cx, this, c::DW_AT_type);
    let has_type = typed.is_some();
    let ret = match typed {
        Some((unit, value)) => die_ref(cx, unit, &value).map(|t| type_of(cx, st, t, 0)),
        None => Some(st.void),
    };
    let file = attr_through(cx, this, c::DW_AT_decl_file)
        .and_then(|(unit, value)| file_index(&value).and_then(|i| file_path(cx, st, unit, i)));
    let line = attr_through(cx, this, c::DW_AT_decl_line).and_then(|(_, v)| v.udata_value()).map(|l| l as u32);

    let mut acc = Acc { params: Vec::new(), locals: Vec::new(), variadic: false, inlines: Vec::new() };
    collect_scope(cx, st, unit_idx, node, &mut acc, 0, 0);
    acc.inlines.sort_by_key(|i| (i.low, i.depth));

    let name_only = !has_type
        && line.is_none()
        && acc.params.is_empty()
        && acc.locals.is_empty()
        && !acc.variadic
        && matches!(frame_base, FrameBase::Unknown);
    Some(DwFunction {
        linkage,
        low,
        high,
        file,
        line,
        info: FunctionInfo { name, ret, params: acc.params, locals: acc.locals, variadic: acc.variadic, frame_base },
        inlines: acc.inlines,
        name_only,
    })
}

fn collect_scope<'a>(
    cx: &Cx<'a, '_>,
    st: &mut St,
    unit_idx: usize,
    node: Node<'a, '_, '_>,
    acc: &mut Acc,
    inline_depth: u32,
    nesting: u32,
) {
    if nesting > 64 {
        return;
    }
    let mut children = node.children();
    while let Ok(Some(child)) = children.next() {
        let tag = child.entry().tag();
        match tag {
            c::DW_TAG_formal_parameter if inline_depth == 0 => {
                let var = build_var(cx, st, unit_idx, child.entry());
                acc.params.push(var);
            }
            c::DW_TAG_variable if inline_depth == 0 => {
                let var = build_var(cx, st, unit_idx, child.entry());
                if !var.name.is_empty() {
                    acc.locals.push(var);
                }
            }
            c::DW_TAG_unspecified_parameters if inline_depth == 0 => acc.variadic = true,
            c::DW_TAG_lexical_block => collect_scope(cx, st, unit_idx, child, acc, inline_depth, nesting + 1),
            c::DW_TAG_inlined_subroutine => {
                {
                    let entry = child.entry();
                    let this = DieRef { unit: unit_idx, offset: entry.offset() };
                    let callee = name_through(cx, this, c::DW_AT_name)
                        .or_else(|| name_through(cx, this, c::DW_AT_linkage_name))
                        .unwrap_or_else(|| "?".to_string());
                    let call_file = entry
                        .attr_value(c::DW_AT_call_file)
                        .and_then(|v| file_index(&v))
                        .and_then(|i| file_path(cx, st, unit_idx, i));
                    let call_line =
                        entry.attr_value(c::DW_AT_call_line).and_then(|v| v.udata_value()).map(|l| l as u32);
                    for (low, high) in valid_ranges(cx, unit_idx, entry) {
                        if acc.inlines.len() < 20_000 {
                            acc.inlines.push(InlineSite {
                                callee: callee.clone(),
                                low,
                                high,
                                call_file: call_file.clone(),
                                call_line,
                                depth: inline_depth,
                            });
                        }
                    }
                }
                collect_scope(cx, st, unit_idx, child, acc, inline_depth + 1, nesting + 1);
            }
            _ => {}
        }
    }
}

fn build_var<'a>(cx: &Cx<'a, '_>, st: &mut St, unit_idx: usize, entry: &Entry<'a>) -> Var {
    let this = DieRef { unit: unit_idx, offset: entry.offset() };
    let name = name_through(cx, this, c::DW_AT_name).unwrap_or_default();
    let ty = match attr_through(cx, this, c::DW_AT_type) {
        Some((unit, value)) => die_ref(cx, unit, &value).map(|t| type_of(cx, st, t, 0)),
        None => type_attr(cx, st, unit_idx, entry),
    };
    let unit = &cx.units[unit_idx];
    let mut locs = Vec::new();
    match entry.attr_value(c::DW_AT_location) {
        Some(AV::Exprloc(expr)) => locs.push(VarLoc { range: None, place: decode_place(expr, unit.encoding()) }),
        Some(value) => {
            if let Ok(Some(mut list)) = cx.dwarf.attr_locations(unit, value) {
                while let Ok(Some(item)) = list.next() {
                    locs.push(VarLoc {
                        range: Some((item.range.begin, item.range.end)),
                        place: decode_place(item.data, unit.encoding()),
                    });
                    if locs.len() >= 64 {
                        break;
                    }
                }
            }
        }
        None => {}
    }
    Var { name, ty, locs }
}

/// DWARF number of the RISC-V register that holds the length of a vector register in
/// bytes (`vlenb`, control and status register 0xc22; those are numbered from 4096).
const DW_RISCV_VLENB: u16 = 4096 + 0xc22;

/// A location in the part of a RISC-V frame that holds vectors: the frame base plus a
/// constant plus a multiple of the length of a vector register, computed on the DWARF
/// stack (`DW_OP_fbreg -48, DW_OP_lit2, DW_OP_bregx vlenb 0, DW_OP_mul, DW_OP_minus`).
fn scaled_place(expr: gimli::Expression<Slice>, encoding: gimli::Encoding) -> Option<Place> {
    /// frame base × `fb` + `c` + vlenb × `v`
    #[derive(Clone, Copy)]
    struct Val {
        fb: i64,
        c: i64,
        v: i64,
    }
    let mut stack: Vec<Val> = Vec::new();
    let mut ops = expr.operations(encoding);
    let mut seen_vlenb = false;
    while let Ok(Some(op)) = ops.next() {
        match op {
            Operation::FrameOffset { offset } => stack.push(Val { fb: 1, c: offset, v: 0 }),
            Operation::UnsignedConstant { value } => stack.push(Val { fb: 0, c: value as i64, v: 0 }),
            Operation::SignedConstant { value } => stack.push(Val { fb: 0, c: value, v: 0 }),
            Operation::RegisterOffset { register, offset, .. } if register.0 == DW_RISCV_VLENB => {
                seen_vlenb = true;
                stack.push(Val { fb: 0, c: offset, v: 1 });
            }
            Operation::PlusConstant { value } => stack.last_mut()?.c += value as i64,
            Operation::Plus | Operation::Minus => {
                let (b, a) = (stack.pop()?, stack.last_mut()?);
                let s = if matches!(op, Operation::Minus) { -1 } else { 1 };
                a.fb += s * b.fb;
                a.c = a.c.wrapping_add(s * b.c);
                a.v += s * b.v;
            }
            Operation::Mul => {
                let (b, a) = (stack.pop()?, stack.pop()?);
                // One side is a plain number.
                let (k, x) = if a.fb == 0 && a.v == 0 {
                    (a.c, b)
                } else if b.fb == 0 && b.v == 0 {
                    (b.c, a)
                } else {
                    return None;
                };
                stack.push(Val { fb: x.fb * k, c: x.c.wrapping_mul(k), v: x.v * k });
            }
            Operation::Shl => {
                let (b, a) = (stack.pop()?, stack.last_mut()?);
                if b.fb != 0 || b.v != 0 || !(0..32).contains(&b.c) {
                    return None;
                }
                a.fb <<= b.c;
                a.c <<= b.c;
                a.v <<= b.c;
            }
            Operation::Neg => {
                let a = stack.last_mut()?;
                *a = Val { fb: -a.fb, c: a.c.wrapping_neg(), v: -a.v };
            }
            _ => return None,
        }
        if stack.len() > 16 {
            return None;
        }
    }
    match stack[..] {
        [Val { fb: 1, c, v }] if seen_vlenb && v != 0 => Some(Place::FrameOffsetScaled(c, v)),
        _ => None,
    }
}

/// Reduce a location expression to the few shapes the decompiler understands.
fn decode_place(expr: gimli::Expression<Slice>, encoding: gimli::Encoding) -> Place {
    if let Some(place) = scaled_place(expr, encoding) {
        return place;
    }
    let mut ops = expr.operations(encoding);
    let Ok(Some(first)) = ops.next() else { return Place::Unknown };
    let second = ops.next().ok().flatten();
    match (first, second) {
        (Operation::Register { register }, None) => Place::Reg(register.0),
        (Operation::Register { register }, Some(Operation::Piece { .. })) => Place::Reg(register.0),
        (Operation::RegisterOffset { register, offset, .. }, None) => Place::RegOffset(register.0, offset),
        (Operation::FrameOffset { offset }, None) => Place::FrameOffset(offset),
        // One piece and nothing after it: a `long double`, whose value is ten of the
        // sixteen bytes it takes.
        (Operation::FrameOffset { offset }, Some(Operation::Piece { .. }))
            if ops.next().ok().flatten().is_none() =>
        {
            Place::FrameOffset(offset)
        }
        (Operation::Address { address }, None) => Place::Addr(address),
        (Operation::CallFrameCFA, None) => Place::CfaOffset(0),
        (Operation::CallFrameCFA, Some(Operation::PlusConstant { value })) => Place::CfaOffset(value as i64),
        _ => Place::Unknown,
    }
}

// ---------------------------------------------------------------------------------------
// Lines
// ---------------------------------------------------------------------------------------

fn collect_lines(cx: &Cx, st: &mut St, unit_idx: usize, out: &mut Vec<LineRange>) {
    let Some(program) = cx.units[unit_idx].line_program.clone() else { return };
    let mut rows = program.rows();
    // (address, file index, line, column) of the row that is still open.
    let mut open: Option<(u64, u64, u32, u32)> = None;
    let mut ids: HashMap<u64, Option<u32>> = HashMap::new();
    while let Ok(Some((_, row))) = rows.next_row() {
        let addr = row.address();
        if let Some((start, file, line, col)) = open {
            if addr > start && line != 0 && cx.image.is_code(start) {
                let id = *ids
                    .entry(file)
                    .or_insert_with(|| file_path(cx, st, unit_idx, file).map(|p| st.file_id(&p)));
                if let Some(id) = id {
                    out.push(LineRange { addr: start, end: addr, file: id, line, col });
                }
            }
        }
        open = if row.end_sequence() {
            None
        } else {
            let line = row.line().map(|l| l.get() as u32).unwrap_or(0);
            let col = match row.column() {
                gimli::ColumnType::Column(c) => c.get() as u32,
                gimli::ColumnType::LeftEdge => 0,
            };
            Some((addr, row.file_index(), line, col))
        };
    }
}
