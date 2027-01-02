//! Debug-information model handed to the decompiler. Plain data, produced from DWARF by
//! `abyss-elf` (or by hand in tests).

/// Index into [`TypeTable::types`].
pub type TypeId = u32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    /// Byte offset from the start of the struct.
    pub offset: u64,
    pub ty: TypeId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Unknown,
    Void,
    Bool,
    /// `name` is the C spelling (`int`, `unsigned long`, `char`).
    Int { name: String, size: u8, signed: bool },
    Float { name: String, size: u8 },
    Pointer { to: TypeId },
    /// Struct, class or union. `name` is empty for anonymous ones.
    Struct { name: String, size: u64, fields: Vec<Field>, is_union: bool },
    Array { elem: TypeId, count: Option<u64> },
    Typedef { name: String, to: TypeId },
    /// `const`, `volatile` and `restrict` wrappers, kept so types print as written.
    Qualified { qualifier: String, to: TypeId },
    Enum { name: String, size: u8 },
    Function,
}

/// All types reachable from one binary's debug information.
#[derive(Debug, Clone, Default)]
pub struct TypeTable {
    pub types: Vec<Type>,
}

impl TypeTable {
    pub fn get(&self, id: TypeId) -> &Type {
        self.types.get(id as usize).unwrap_or(&Type::Unknown)
    }

    pub fn add(&mut self, ty: Type) -> TypeId {
        self.types.push(ty);
        (self.types.len() - 1) as TypeId
    }

    /// Follow typedefs and qualifiers to the underlying type. Stops after a bounded
    /// number of steps so a malformed cyclic table cannot hang the caller.
    pub fn resolve(&self, mut id: TypeId) -> TypeId {
        for _ in 0..64 {
            match self.get(id) {
                Type::Typedef { to, .. } | Type::Qualified { to, .. } => id = *to,
                _ => break,
            }
        }
        id
    }

    /// Size in bytes, when known. `ptr_size` is the target's pointer size.
    pub fn size_of(&self, id: TypeId, ptr_size: u64) -> Option<u64> {
        match self.get(self.resolve(id)) {
            Type::Bool => Some(1),
            Type::Int { size, .. } | Type::Float { size, .. } | Type::Enum { size, .. } => {
                Some(*size as u64)
            }
            Type::Pointer { .. } => Some(ptr_size),
            Type::Struct { size, .. } => Some(*size),
            Type::Array { elem, count } => {
                let n = (*count)?;
                self.size_of(*elem, ptr_size).map(|s| s * n)
            }
            _ => None,
        }
    }

    /// C spelling of a type, e.g. `const struct point *`. Never recurses into struct
    /// bodies, so it terminates on self-referential types.
    pub fn name_of(&self, id: TypeId) -> String {
        self.name_depth(id, 0)
    }

    fn name_depth(&self, id: TypeId, depth: u32) -> String {
        if depth > 16 {
            return "?".to_string();
        }
        match self.get(id) {
            Type::Unknown => "?".to_string(),
            Type::Void => "void".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Int { name, .. } | Type::Float { name, .. } => name.clone(),
            Type::Pointer { to } => {
                let inner = self.name_depth(*to, depth + 1);
                if inner.ends_with('*') {
                    format!("{inner}*")
                } else {
                    format!("{inner} *")
                }
            }
            Type::Struct { name, is_union, .. } => {
                let kw = if *is_union { "union" } else { "struct" };
                if name.is_empty() {
                    format!("{kw} <anon>")
                } else {
                    format!("{kw} {name}")
                }
            }
            Type::Array { elem, count } => match count {
                Some(n) => format!("{}[{n}]", self.name_depth(*elem, depth + 1)),
                None => format!("{}[]", self.name_depth(*elem, depth + 1)),
            },
            Type::Typedef { name, .. } => name.clone(),
            Type::Qualified { qualifier, to } => {
                format!("{qualifier} {}", self.name_depth(*to, depth + 1))
            }
            Type::Enum { name, .. } => {
                if name.is_empty() {
                    "enum <anon>".to_string()
                } else {
                    format!("enum {name}")
                }
            }
            Type::Function => "void (*)()".to_string(),
        }
    }
}

/// Where a variable lives, in DWARF terms.
///
/// Register numbers are DWARF numbers. x86-64: 0 rax, 1 rdx, 2 rcx, 3 rbx, 4 rsi, 5 rdi,
/// 6 rbp, 7 rsp, 8..=15 r8..r15, 17..=32 xmm0..xmm15. RISC-V: 0..=31 x0..x31,
/// 32..=63 f0..f31, 96..=127 v0..v31.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The value is in a register (`DW_OP_regN`).
    Reg(u16),
    /// In memory at `frame_base + offset` (`DW_OP_fbreg`).
    FrameOffset(i64),
    /// In memory at `reg + offset` (`DW_OP_bregN`).
    RegOffset(u16, i64),
    /// In memory at `CFA + offset`. The CFA is the stack pointer value just before the
    /// call instruction that entered this function.
    CfaOffset(i64),
    /// Static storage at a fixed address.
    Addr(u64),
    /// RISC-V: in memory at `frame_base + offset + n × vlenb`, where `vlenb` is the
    /// length of a vector register in bytes: the part of a frame that holds vectors is
    /// laid out in those (`DW_OP_fbreg`, then arithmetic on `DW_OP_bregx vlenb`).
    FrameOffsetScaled(i64, i64),
    /// Location expression this model cannot express.
    Unknown,
}

/// A variable's location over part of the function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarLoc {
    /// Address range `[start, end)` the location is valid for. `None` means the whole
    /// function (a single location expression rather than a location list).
    pub range: Option<(u64, u64)>,
    pub place: Place,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Var {
    pub name: String,
    pub ty: Option<TypeId>,
    /// Empty when the variable was optimized out entirely.
    pub locs: Vec<VarLoc>,
}

/// How `DW_AT_frame_base` is defined for a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameBase {
    /// A register holds the frame base (`DW_OP_reg6` = rbp on x86-64 at -O0,
    /// `DW_OP_reg8` = s0 on RISC-V, or the stack pointer register in optimized code).
    Reg(u16),
    /// `DW_OP_call_frame_cfa`.
    Cfa,
    Unknown,
}

/// Debug information for the function being decompiled.
#[derive(Debug, Clone)]
pub struct FunctionInfo {
    /// Source-level name, as it should appear in the output.
    pub name: String,
    /// `None` when the return type is unknown; a `Type::Void` id for `void`.
    pub ret: Option<TypeId>,
    /// Formal parameters in declaration order.
    pub params: Vec<Var>,
    pub locals: Vec<Var>,
    pub variadic: bool,
    pub frame_base: FrameBase,
}

/// A callee's prototype, used to decide how many arguments a call passes and what it
/// returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub name: String,
    /// `None` when unknown; a `Type::Void` id for `void`.
    pub ret: Option<TypeId>,
    /// Parameter types in order; names are for display only and may be empty.
    pub params: Vec<(String, Option<TypeId>)>,
    pub variadic: bool,
}
