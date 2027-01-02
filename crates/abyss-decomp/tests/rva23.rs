//! The RVA23 profiles beyond the instructions a program must have: what the profiles
//! leave optional, what only a kernel or hypervisor executes, and how the decompiler
//! reads the parts of the calling convention and of the frame that vectors bring.
//! Hand-assembled snippets (llvm-mc), each followed by `ret`.

use abyss_decomp::*;

fn dec(code: &[u8]) -> Decompiled {
    dec_with(code, None, &TypeTable::default(), &NoContext)
}

fn dec_with(code: &[u8], info: Option<&FunctionInfo>, types: &TypeTable, ctx: &dyn Context) -> Decompiled {
    decompile(Arch::Riscv64, code, 0x1000, info, types, ctx, &Options::default())
}

fn clean(d: &Decompiled) {
    assert_eq!(d.stats.unlifted, 0, "{}", d.text);
    assert!(!d.text.contains("__asm"), "{}", d.text);
    assert!(d.warnings.is_empty(), "{:?}\n{}", d.warnings, d.text);
}

/// The types the tests declare things with, as `abyss-elf` hands them over.
struct Types {
    t: TypeTable,
    size_t: TypeId,
    half: TypeId,
    i32m1: TypeId,
    i64m4: TypeId,
    bool16: TypeId,
    void: TypeId,
}

fn types() -> Types {
    let mut t = TypeTable::default();
    let void = t.add(Type::Void);
    let int = t.add(Type::Int { name: "int".into(), size: 4, signed: true });
    let long = t.add(Type::Int { name: "long".into(), size: 8, signed: true });
    let ulong = t.add(Type::Int { name: "unsigned long".into(), size: 8, signed: false });
    let size_t = t.add(Type::Typedef { name: "size_t".into(), to: ulong });
    let half = t.add(Type::Float { name: "_Float16".into(), size: 2 });
    // A vector type as clang describes it: a typedef of the compiler's own name for
    // an array whose length the machine decides.
    let mut vector = |name: &str, elem: TypeId| -> TypeId {
        let array = t.add(Type::Array { elem, count: None });
        let own = t.add(Type::Typedef { name: format!("__rvv_{}", &name[1..]), to: array });
        t.add(Type::Typedef { name: name.into(), to: own })
    };
    let i32m1 = vector("vint32m1_t", int);
    let i64m4 = vector("vint64m4_t", long);
    let bool16 = vector("vbool16_t", int);
    Types { t, size_t, half, i32m1, i64m4, bool16, void }
}

fn param(name: &str, ty: TypeId) -> Var {
    Var { name: name.into(), ty: Some(ty), locs: Vec::new() }
}

fn function(name: &str, ret: TypeId, params: Vec<Var>) -> FunctionInfo {
    FunctionInfo { name: name.into(), ret: Some(ret), params, locals: Vec::new(), variadic: false, frame_base: FrameBase::Unknown }
}

/// A context with one other function in it: where it is, what is known of it.
struct Callee {
    addr: u64,
    code: Option<&'static [u8]>,
    sig: Option<Signature>,
    vector: Option<bool>,
}

impl Context for Callee {
    fn symbol_at(&self, addr: u64) -> Option<String> {
        (addr == self.addr).then(|| "callee".to_string())
    }
    fn symbol_containing(&self, _addr: u64) -> Option<(String, u64)> {
        None
    }
    fn read(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let code = self.code?;
        let from = addr.checked_sub(self.addr)? as usize;
        code.get(from..from.checked_add(len)?).map(|b| b.to_vec())
    }
    fn signature_at(&self, addr: u64) -> Option<Signature> {
        (addr == self.addr).then(|| self.sig.clone()).flatten()
    }
    fn line_at(&self, _addr: u64) -> Option<u32> {
        None
    }
    fn vector_call_at(&self, addr: u64) -> Option<bool> {
        (addr == self.addr).then_some(self.vector).flatten()
    }
}

// ---------------------------------------------------------------- the calling convention

// vsetvli zero, a0, e32, m1, ta, ma; vadd.vv v8, v8, v9; vadd.vv v8, v8, v10; ret
const RV_VADD3: &[u8] = &[0x57, 0x70, 0x05, 0x0d, 0x57, 0x84, 0x84, 0x02, 0x57, 0x04, 0x85, 0x02, 0x82, 0x80];
// vsetvli zero, a0, e32, m1, ta, mu; vadd.vv v8, v9, v10, v0.t; ret
const RV_VMASKED: &[u8] = &[0x57, 0x70, 0x05, 0x05, 0x57, 0x04, 0x95, 0x00, 0x82, 0x80];
// vsetvli zero, a0, e64, m4, ta, ma; vadd.vv v8, v12, v12, v0.t; ret
const RV_VGROUPS: &[u8] = &[0x57, 0x70, 0xa5, 0x0d, 0x57, 0x04, 0xc6, 0x00, 0x82, 0x80];

#[test]
fn vector_arguments_and_the_result_are_where_the_calling_convention_puts_them() {
    // Three vectors come in v8, v9 and v10, the sum goes back in v8; the vector
    // length is the only argument in an integer register.
    let d = dec(RV_VADD3);
    clean(&d);
    assert!(
        d.text.starts_with("vint32m1_t sub_1000(long arg0, vint32m1_t varg0, vint32m1_t varg1, vint32m1_t varg2)"),
        "{}",
        d.text
    );
    assert!(d.text.contains("return vadd_vv(vadd_vv(varg0, varg1, v1), varg2, v1);"), "{}", d.text);
    // In a function known not to take or return vectors the same instructions work
    // on registers nobody set, for nobody: nothing is left of them.
    let known = Callee { addr: 0x1000, code: None, sig: None, vector: Some(false) };
    let d = dec_with(RV_VADD3, None, &TypeTable::default(), &known);
    assert!(d.text.starts_with("void ") && !d.text.contains("varg"), "{}", d.text);
}

#[test]
fn the_first_mask_argument_has_a_register_of_its_own() {
    let d = dec(RV_VMASKED);
    clean(&d);
    // The mask is v0; under "mu" what it leaves out is kept from the destination.
    assert!(d.text.contains("vbool32_t vmask, vint32m1_t varg0, vint32m1_t varg1, vint32m1_t varg2)"), "{}", d.text);
    assert!(d.text.contains("return vadd_vv_keep_m(varg0, varg1, varg2, vmask, "), "{}", d.text);
}

#[test]
fn declared_vector_parameters_are_bound_to_their_registers() {
    let ty = types();
    let info = function(
        "vadd3",
        ty.i32m1,
        vec![param("a", ty.i32m1), param("b", ty.i32m1), param("c", ty.i32m1), param("vl", ty.size_t)],
    );
    let d = dec_with(RV_VADD3, Some(&info), &ty.t, &NoContext);
    clean(&d);
    assert!(d.text.starts_with("vint32m1_t vadd3(vint32m1_t a, vint32m1_t b, vint32m1_t c, size_t vl)"), "{}", d.text);
    assert!(d.text.contains("return vadd_vv(vadd_vv(a, b, v1), c, v1);"), "{}", d.text);

    // A group of four registers starts at a register number that is a multiple of
    // four (v12, since v8 is taken); the first mask goes to v0 and the second takes
    // a register like any other argument.
    let info = function(
        "groups",
        ty.i64m4,
        vec![
            param("a", ty.i32m1),
            param("b", ty.i64m4),
            param("c", ty.i32m1),
            param("m", ty.bool16),
            param("m2", ty.bool16),
            param("vl", ty.size_t),
        ],
    );
    let d = dec_with(RV_VGROUPS, Some(&info), &ty.t, &NoContext);
    clean(&d);
    assert!(d.text.contains("return vadd_vv_m(b, b, m, vsetvli_e64_m4_ta_ma(vl));"), "{}", d.text);
    // Without the declaration the group is one parameter, named after its register.
    let d = dec(RV_VGROUPS);
    clean(&d);
    assert!(d.text.contains("vbool16_t vmask, vint64m4_t varg4)"), "{}", d.text);
}

// The caller: addi sp,sp,-32; sd ra,24(sp); sd s0,16(sp); sd s1,8(sp); mv s0,a0;
// vsetvli s1,a3,e32,m1,ta,ma; vle32.v v8,(a1); vle32.v v9,(a2); mv a0,s1; jal 512;
// vsetvli zero,s1,e32,m1,ta,ma; vse32.v v8,(s0); ld ra,24(sp); ld s0,16(sp);
// ld s1,8(sp); addi sp,sp,32; ret
const RV_VCALLER: &[u8] = &[
    0x01, 0x11, 0x06, 0xec, 0x22, 0xe8, 0x26, 0xe4, 0x2a, 0x84, 0xd7, 0xf4, 0x06, 0x0d, 0x07, 0xe4, 0x05, 0x02, 0x87,
    0x64, 0x06, 0x02, 0x26, 0x85, 0xef, 0x00, 0x00, 0x20, 0x57, 0xf0, 0x04, 0x0d, 0x27, 0x64, 0x04, 0x02, 0xe2, 0x60,
    0x42, 0x64, 0xa2, 0x64, 0x05, 0x61, 0x82, 0x80,
];
// The callee: vsetvli zero, a0, e32, m1, ta, ma; vadd.vv v8, v8, v9; ret
const RV_VCALLEE: &[u8] = &[0x57, 0x70, 0x05, 0x0d, 0x57, 0x84, 0x84, 0x02, 0x82, 0x80];
/// Where the `jal` of the caller goes.
const CALLEE: u64 = 0x1218;

#[test]
fn a_call_passes_vectors_and_takes_one_back() {
    // With a prototype the arguments are in its order, and the result is what the
    // store after the call writes.
    let ty = types();
    let sig = Signature {
        name: "callee".into(),
        ret: Some(ty.i32m1),
        params: vec![("a".into(), Some(ty.i32m1)), ("b".into(), Some(ty.i32m1)), ("vl".into(), Some(ty.size_t))],
        variadic: false,
    };
    let known = Callee { addr: CALLEE, code: None, sig: Some(sig), vector: Some(true) };
    let d = dec_with(RV_VCALLER, None, &ty.t, &known);
    clean(&d);
    assert!(d.text.contains("vse32_v(callee(v2, v3, v1), arg0, "), "{}", d.text);
    assert!(d.text.starts_with("void sub_1000("), "{}", d.text);

    // Without one, the registers the callee reads before it writes them are the
    // arguments, after those in integer registers.
    let looked = Callee { addr: CALLEE, code: Some(RV_VCALLEE), sig: None, vector: None };
    let d = dec_with(RV_VCALLER, None, &TypeTable::default(), &looked);
    clean(&d);
    assert!(d.text.contains("vse32_v(callee(v1, v2, v3), arg0, "), "{}", d.text);

    // Of a callee nothing is known about, the vector read after the call says that
    // it returns one, and so that it takes those set up in front of the call.
    let d = dec(RV_VCALLER);
    clean(&d);
    assert!(d.text.contains("vse32_v(sub_1218(v1, v2, v3), arg0, "), "{}", d.text);

    // A callee known to take no vectors leaves the registers as a call does.
    let plain = Callee { addr: CALLEE, code: Some(RV_VCALLEE), sig: None, vector: Some(false) };
    let d = dec_with(RV_VCALLER, None, &TypeTable::default(), &plain);
    assert!(d.text.contains("callee(v1);"), "{}", d.text);
    assert!(d.warnings.iter().any(|w| w.contains("reads register v8")), "{:?}", d.warnings);
}

#[test]
fn a_prototype_says_what_the_elements_of_its_arguments_are() {
    // The caller only loads the two vectors and passes them on: no instruction says
    // what their elements are. The prototype of the callee does.
    let mut ty = types();
    let float = ty.t.add(Type::Float { name: "float".into(), size: 4 });
    let array = ty.t.add(Type::Array { elem: float, count: None });
    let own = ty.t.add(Type::Typedef { name: "__rvv_float32m1_t".into(), to: array });
    let f32m1 = ty.t.add(Type::Typedef { name: "vfloat32m1_t".into(), to: own });
    let sig = Signature {
        name: "callee".into(),
        ret: Some(f32m1),
        params: vec![("a".into(), Some(f32m1)), ("b".into(), Some(f32m1)), ("vl".into(), Some(ty.size_t))],
        variadic: false,
    };
    let known = Callee { addr: CALLEE, code: None, sig: Some(sig), vector: Some(true) };
    let d = dec_with(RV_VCALLER, None, &ty.t, &known);
    clean(&d);
    assert!(d.text.contains("vfloat32m1_t v2 = vle32_v("), "{}", d.text);
    assert!(d.text.contains("vfloat32m1_t v3 = vle32_v("), "{}", d.text);
    assert!(!d.text.contains("vint32m1_t"), "{}", d.text);
}

// ---------------------------------------------------------------- the frame

// addi sp,sp,-32; sd ra,24(sp); sd s0,16(sp); csrr a1,vlenb; slli a1,a1,1; sub sp,sp,a1;
// addi a1,sp,16; vs1r.v v8,(a1); mv s0,a0; vsetvli zero,a0,e32,m1,ta,ma;
// vadd.vv v9,v8,v9; csrr a0,vlenb; add a0,a0,sp; addi a0,a0,16; vs1r.v v9,(a0);
// jalr a2; csrr a0,vlenb; add a0,a0,sp; addi a0,a0,16; vl1re8.v v8,(a0); addi a0,sp,16;
// vl1re8.v v9,(a0); vsetvli zero,s0,e32,m1,ta,ma; vmul.vv v8,v8,v9; csrr a0,vlenb;
// sh1add sp,a0,sp; ld ra,24(sp); ld s0,16(sp); addi sp,sp,32; ret
const RV_SPILL: &[u8] = &[
    0x01, 0x11, 0x06, 0xec, 0x22, 0xe8, 0xf3, 0x25, 0x20, 0xc2, 0x86, 0x05, 0x33, 0x01, 0xb1, 0x40, 0x0c, 0x08, 0x27,
    0x84, 0x85, 0x02, 0x2a, 0x84, 0x57, 0x70, 0x05, 0x0d, 0xd7, 0x84, 0x84, 0x02, 0x73, 0x25, 0x20, 0xc2, 0x0a, 0x95,
    0x41, 0x05, 0xa7, 0x04, 0x85, 0x02, 0x02, 0x96, 0x73, 0x25, 0x20, 0xc2, 0x0a, 0x95, 0x41, 0x05, 0x07, 0x04, 0x85,
    0x02, 0x08, 0x08, 0x87, 0x04, 0x85, 0x02, 0x57, 0x70, 0x04, 0x0d, 0x57, 0xa4, 0x84, 0x96, 0x73, 0x25, 0x20, 0xc2,
    0x33, 0x21, 0x25, 0x20, 0xe2, 0x60, 0x42, 0x64, 0x05, 0x61, 0x82, 0x80,
];

#[test]
fn vectors_saved_in_the_frame_across_a_call_are_values() {
    // The frame has two registers' worth of room whose size the machine decides
    // (vlenb): that is a frame like any other, not an alloca. What is saved there in
    // front of the call and loaded after it is one value.
    let d = dec(RV_SPILL);
    clean(&d);
    assert!(!d.text.contains("vlenb") && !d.text.contains("vs1r") && !d.text.contains("vl1re8"), "{}", d.text);
    assert!(d.text.contains("(*arg2)();"), "{}", d.text);
    assert!(
        d.text.contains("return vmul_vv(vadd_vv(varg0, varg1, vsetvli_e32_m1_ta_ma(arg0)), varg0, "),
        "{}",
        d.text
    );
    // The vector result is the result, though the code that frees the frame leaves
    // a number in the integer return register after it.
    assert!(d.text.starts_with("vint32m1_t sub_1000("), "{}", d.text);
}

// The registers v1 to v7 and v24 to v31 saved one after the other as a function that
// takes vectors has to before it uses them (csrr t0,vlenb; then sub sp,sp,t0;
// vs1r.v vN,(sp) for each), then vsetvli zero,a0,e32,m1,ta,ma; vadd.vv v1,v8,v9;
// vmul.vv v24,v1,v8; vmv1r.v v8,v24; and all of them loaded back (vl1re64.v vN,(sp);
// add sp,sp,t0); ret
const RV_SAVED: &[u8] = &[
    0xf3, 0x22, 0x20, 0xc2, 0x33, 0x01, 0x51, 0x40, 0xa7, 0x00, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0x27, 0x01, 0x81,
    0x02, 0x33, 0x01, 0x51, 0x40, 0xa7, 0x01, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0x27, 0x02, 0x81, 0x02, 0x33, 0x01,
    0x51, 0x40, 0xa7, 0x02, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0x27, 0x03, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0xa7,
    0x03, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0x27, 0x0c, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0xa7, 0x0c, 0x81, 0x02,
    0x33, 0x01, 0x51, 0x40, 0x27, 0x0d, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0xa7, 0x0d, 0x81, 0x02, 0x33, 0x01, 0x51,
    0x40, 0x27, 0x0e, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0xa7, 0x0e, 0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0x27, 0x0f,
    0x81, 0x02, 0x33, 0x01, 0x51, 0x40, 0xa7, 0x0f, 0x81, 0x02, 0x57, 0x70, 0x05, 0x0d, 0xd7, 0x80, 0x84, 0x02, 0x57,
    0x2c, 0x14, 0x96, 0x57, 0x34, 0x80, 0x9f, 0xf3, 0x22, 0x20, 0xc2, 0x87, 0x7f, 0x81, 0x02, 0x16, 0x91, 0x07, 0x7f,
    0x81, 0x02, 0x16, 0x91, 0x87, 0x7e, 0x81, 0x02, 0x16, 0x91, 0x07, 0x7e, 0x81, 0x02, 0x16, 0x91, 0x87, 0x7d, 0x81,
    0x02, 0x16, 0x91, 0x07, 0x7d, 0x81, 0x02, 0x16, 0x91, 0x87, 0x7c, 0x81, 0x02, 0x16, 0x91, 0x07, 0x7c, 0x81, 0x02,
    0x16, 0x91, 0x87, 0x73, 0x81, 0x02, 0x16, 0x91, 0x07, 0x73, 0x81, 0x02, 0x16, 0x91, 0x87, 0x72, 0x81, 0x02, 0x16,
    0x91, 0x07, 0x72, 0x81, 0x02, 0x16, 0x91, 0x87, 0x71, 0x81, 0x02, 0x16, 0x91, 0x07, 0x71, 0x81, 0x02, 0x16, 0x91,
    0x87, 0x70, 0x81, 0x02, 0x16, 0x91, 0x82, 0x80,
];

#[test]
fn vector_registers_saved_for_the_caller_are_not_shown() {
    // Fifteen registers pushed one length of a vector register at a time and popped
    // again: the frame stays a known place all the way down, what is saved is what
    // comes back, and a move of a whole register is a copy.
    let d = dec(RV_SAVED);
    clean(&d);
    assert!(d.text.contains("return vmul_vv(vadd_vv(varg0, varg1, v1), varg0, v1);"), "{}", d.text);
    assert!(!d.text.contains("vs1r") && !d.text.contains("vlenb") && !d.text.contains("vmv1r"), "{}", d.text);
}

// Unoptimized: addi sp,sp,-48; sd ra,40(sp); sd s0,32(sp); addi s0,sp,48; csrr a1,vlenb;
// sub sp,sp,a1; csrr a1,vlenb; sub a1,s0,a1; addi a1,a1,-48; sd a1,-40(s0);
// vsetvli a2,zero,e32,m1,ta,ma; vse32.v v8,(a1); sd a0,-32(s0); ld a1,-40(s0);
// vle32.v v9,(a1); ld a0,-32(s0); vsetvli zero,a0,e32,m1,ta,ma; vadd.vv v8,v9,v9;
// addi sp,s0,-48; ld ra,40(sp); ld s0,32(sp); addi sp,sp,48; ret
const RV_VO0: &[u8] = &[
    0x79, 0x71, 0x06, 0xf4, 0x22, 0xf0, 0x00, 0x18, 0xf3, 0x25, 0x20, 0xc2, 0x33, 0x01, 0xb1, 0x40, 0xf3, 0x25, 0x20,
    0xc2, 0xb3, 0x05, 0xb4, 0x40, 0x93, 0x85, 0x05, 0xfd, 0x23, 0x3c, 0xb4, 0xfc, 0x57, 0x76, 0x00, 0x0d, 0x27, 0xe4,
    0x05, 0x02, 0x23, 0x30, 0xa4, 0xfe, 0x83, 0x35, 0x84, 0xfd, 0x87, 0xe4, 0x05, 0x02, 0x03, 0x35, 0x04, 0xfe, 0x57,
    0x70, 0x05, 0x0d, 0x57, 0x84, 0x94, 0x02, 0x13, 0x01, 0x04, 0xfd, 0xa2, 0x70, 0x02, 0x74, 0x45, 0x61, 0x82, 0x80,
];

#[test]
fn unoptimized_code_keeps_vectors_and_their_addresses_in_the_frame() {
    // The vector is stored whole (as many elements as there are) through an address
    // that is itself kept in a slot, and loaded back through it.
    let d = dec(RV_VO0);
    clean(&d);
    assert!(d.text.contains("return vadd_vv(varg0, varg0, vsetvli_e32_m1_ta_ma(arg0));"), "{}", d.text);
    // With the declaration, and the place the debug information gives the parameter
    // in the part of the frame that is laid out in lengths of a vector register.
    let ty = types();
    let mut a = param("a", ty.i32m1);
    a.locs.push(VarLoc { range: None, place: Place::FrameOffsetScaled(-48, -1) });
    let mut vl = param("vl", ty.size_t);
    vl.locs.push(VarLoc { range: None, place: Place::FrameOffset(-32) });
    let mut info = function("twice", ty.i32m1, vec![a, vl]);
    info.frame_base = FrameBase::Reg(8);
    let d = dec_with(RV_VO0, Some(&info), &ty.t, &NoContext);
    clean(&d);
    assert!(d.text.contains("return vadd_vv(a, a, vsetvli_e32_m1_ta_ma(vl));"), "{}", d.text);
}

// A local array next to a vector kept across a call, as clang lays the frame out when
// it has no frame pointer: the array is below the vector, so its place is an offset
// from a stack pointer that is a length of a vector register down.
// addi sp,sp,-96; sd ra,88(sp); sd s0,80(sp); sd s1,72(sp); csrr a2,vlenb; sub sp,sp,a2;
// li a2,8; minu s0,a1,a2; vsetvli zero,s0,e32,m1,ta,ma; vle32.v v8,(a0); addi a0,sp,64;
// vs1r.v v8,(a0); addi a0,sp,24; li a1,8; addi s1,sp,24; jal callee; addi a0,sp,64;
// vl1r.v v8,(a0); vsetvli zero,s0,e32,m1,ta,ma; vse32.v v8,(s1); lw a0,24(sp);
// lw a1,52(sp); addw a0,a0,a1; csrr a1,vlenb; add sp,sp,a1; ld ra,88(sp); ld s0,80(sp);
// ld s1,72(sp); addi sp,sp,96; ret
const RV_LOCAL: &[u8] = &[
    0x1d, 0x71, 0x86, 0xec, 0xa2, 0xe8, 0xa6, 0xe4, 0x73, 0x26, 0x20, 0xc2, 0x33, 0x01, 0xc1, 0x40, 0x21, 0x46, 0x33,
    0xd4, 0xc5, 0x0a, 0x57, 0x70, 0x04, 0x0d, 0x07, 0x64, 0x05, 0x02, 0x88, 0x00, 0x27, 0x04, 0x85, 0x02, 0x28, 0x08,
    0xa1, 0x45, 0x24, 0x08, 0xef, 0x00, 0xc0, 0x09, 0x88, 0x00, 0x07, 0x04, 0x85, 0x02, 0x57, 0x70, 0x04, 0x0d, 0x27,
    0xe4, 0x04, 0x02, 0x62, 0x45, 0xd2, 0x55, 0x2d, 0x9d, 0xf3, 0x25, 0x20, 0xc2, 0x2e, 0x91, 0xe6, 0x60, 0x46, 0x64,
    0xa6, 0x64, 0x25, 0x61, 0x82, 0x80,
];
/// Where its `jal` goes, and a callee that reads its two arguments: sw a1,0(a0); ret
const LOCAL_CALLEE: u64 = 0x10c6;
const RV_TAKES_TWO: &[u8] = &[0x0c, 0xc1, 0x82, 0x80];

#[test]
fn a_local_below_the_vectors_of_a_frame_is_an_object_like_any_other() {
    // Its address goes to the callee: that is an argument, and what is in the array
    // stays memory. The vector saved above it is a value all the same: nothing that
    // is as long as a vector register is part of an array.
    let callee = Callee { addr: LOCAL_CALLEE, code: Some(RV_TAKES_TWO), sig: None, vector: Some(false) };
    let d = dec_with(RV_LOCAL, None, &TypeTable::default(), &callee);
    clean(&d);
    assert!(d.text.contains("callee(&var_48_1v, 8"), "{}", d.text);
    assert!(d.text.contains("return var_48_1v + var_2c_1v;"), "{}", d.text);
    assert!(!d.text.contains("vlenb") && !d.text.contains("vs1r") && !d.text.contains("vl1r"), "{}", d.text);
    assert!(d.text.contains("vse32_v(var_20_1v, &var_48_1v, "), "{}", d.text);

    // Debug information places the array from the stack pointer (`DW_OP_fbreg 24`
    // with the stack pointer as the frame base): where the stack pointer is for
    // most of the function has the length of a vector register in it.
    let mut ty = types();
    let int = ty.t.add(Type::Int { name: "int".into(), size: 4, signed: true });
    let array = ty.t.add(Type::Array { elem: int, count: Some(8) });
    let mut info = function("local_and_vector", int, vec![param("p", ty.size_t), param("n", ty.size_t)]);
    info.frame_base = FrameBase::Reg(2);
    info.locals.push(Var {
        name: "buf".into(),
        ty: Some(array),
        locs: vec![VarLoc { range: None, place: Place::FrameOffset(24) }],
    });
    let d = dec_with(RV_LOCAL, Some(&info), &ty.t, &callee);
    clean(&d);
    assert!(d.text.contains("int buf[8];"), "{}", d.text);
    assert!(d.text.contains("callee(buf, 8"), "{}", d.text);
    assert!(d.text.contains("return buf[0] + buf[7];"), "{}", d.text);
    assert!(!d.text.contains("vlenb"), "{}", d.text);
}

// Ten integer arguments from a frame that keeps a vector across the call: the last
// two go in memory at the stack pointer, which is a length of a vector register
// below the rest of the frame. After the call the first element of the vector is
// loaded from where the vector was saved (clang's `vmv.x.s` of a saved vector).
// addi sp,sp,-64; sd ra,56(sp); csrr a2,vlenb; sub sp,sp,a2; mv t0,a1;
// vsetvli zero,a1,e32,m1,ta,ma; vle32.v v8,(a0); addi a0,sp,48; vs1r.v v8,(a0);
// li t1,9; li a0,1 ... li a7,8; sd t1,0(sp); sd t0,8(sp); jal callee; lw a1,48(sp);
// addw a0,a0,a1; csrr a1,vlenb; add sp,sp,a1; ld ra,56(sp); addi sp,sp,64; ret
const RV_MANY: &[u8] = &[
    0x39, 0x71, 0x06, 0xfc, 0x73, 0x26, 0x20, 0xc2, 0x33, 0x01, 0xc1, 0x40, 0xae, 0x82, 0x57, 0xf0, 0x05, 0x0d, 0x07,
    0x64, 0x05, 0x02, 0x08, 0x18, 0x27, 0x04, 0x85, 0x02, 0x25, 0x43, 0x05, 0x45, 0x89, 0x45, 0x0d, 0x46, 0x91, 0x46,
    0x15, 0x47, 0x99, 0x47, 0x1d, 0x48, 0xa1, 0x48, 0x1a, 0xe0, 0x16, 0xe4, 0xef, 0x00, 0x40, 0x01, 0xc2, 0x55, 0x2d,
    0x9d, 0xf3, 0x25, 0x20, 0xc2, 0x2e, 0x91, 0xe2, 0x70, 0x21, 0x61, 0x82, 0x80,
];
// The callee, which follows it: ld t0,8(sp); ld t1,0(sp); add a0,a0,a1; ... ret
const RV_TAKES_TEN: &[u8] = &[
    0xa2, 0x62, 0x02, 0x63, 0x2e, 0x95, 0x36, 0x96, 0x3e, 0x97, 0x32, 0x95, 0x42, 0x97, 0x3a, 0x95, 0x46, 0x95, 0x1a,
    0x95, 0x16, 0x95, 0x82, 0x80,
];

#[test]
fn arguments_in_memory_are_found_in_a_frame_with_vectors() {
    let callee = Callee { addr: 0x1000 + RV_MANY.len() as u64, code: Some(RV_TAKES_TEN), sig: None, vector: Some(false) };
    let d = dec_with(RV_MANY, None, &TypeTable::default(), &callee);
    clean(&d);
    assert!(d.text.contains("callee(1, 2, 3, 4, 5, 6, 7, 8, 9, arg1)"), "{}", d.text);
    // The scalar load from where the vector was saved is its first element.
    assert!(d.text.contains("(int)vmv_x_s(var_10_1v)"), "{}", d.text);
    assert!(d.text.contains("vint32m1_t var_10_1v = vle32_v(arg0, "), "{}", d.text);
    assert!(!d.text.contains("vlenb") && !d.text.contains("vs1r"), "{}", d.text);
}

// A float taken from a vector that was saved across a call, and the frame given back
// after it, which leaves its size in a0:
// addi sp,sp,-48; sd ra,40(sp); csrr a2,vlenb; sub sp,sp,a2; vsetvli zero,a1,e32,m1,ta,ma;
// vle32.v v8,(a0); addi a0,sp,32; vs1r.v v8,(a0); jal callee; flw fa0,32(sp);
// csrr a0,vlenb; add sp,sp,a0; ld ra,40(sp); addi sp,sp,48; ret
const RV_FIRST_FLOAT: &[u8] = &[
    0x79, 0x71, 0x06, 0xf4, 0x73, 0x26, 0x20, 0xc2, 0x33, 0x01, 0xc1, 0x40, 0x57, 0xf0, 0x05, 0x0d, 0x07, 0x64, 0x05,
    0x02, 0x08, 0x10, 0x27, 0x04, 0x85, 0x02, 0xef, 0x00, 0xc0, 0x0a, 0x07, 0x25, 0x01, 0x02, 0x73, 0x25, 0x20, 0xc2,
    0x2a, 0x91, 0xa2, 0x70, 0x45, 0x61, 0x82, 0x80,
];

// The same frame around a call, and a store of the vector after it:
// addi sp,sp,-64; sd ra,56(sp); sd s0,48(sp); sd s1,40(sp); csrr a3,vlenb; sub sp,sp,a3;
// mv s0,a2; vsetvli zero,a2,e32,m1,ta,ma; vle32.v v8,(a1); addi a1,sp,32; vs1r.v v8,(a1);
// mv s1,a0; jal callee; addi a0,sp,32; vl1r.v v8,(a0); vsetvli zero,s0,e32,m1,ta,ma;
// vse32.v v8,(s1); csrr a0,vlenb; add sp,sp,a0; ld ra,56(sp); ld s0,48(sp); ld s1,40(sp);
// addi sp,sp,64; ret
const RV_STORES_AFTER_CALL: &[u8] = &[
    0x39, 0x71, 0x06, 0xfc, 0x22, 0xf8, 0x26, 0xf4, 0xf3, 0x26, 0x20, 0xc2, 0x33, 0x01, 0xd1, 0x40, 0x32, 0x84, 0x57,
    0x70, 0x06, 0x0d, 0x07, 0xe4, 0x05, 0x02, 0x0c, 0x10, 0x27, 0x84, 0x85, 0x02, 0xaa, 0x84, 0xef, 0x00, 0xa0, 0x02,
    0x08, 0x10, 0x07, 0x04, 0x85, 0x02, 0x57, 0x70, 0x04, 0x0d, 0x27, 0xe4, 0x04, 0x02, 0x73, 0x25, 0x20, 0xc2, 0x2a,
    0x91, 0xe2, 0x70, 0x42, 0x74, 0xa2, 0x74, 0x21, 0x61, 0x82, 0x80,
];

#[test]
fn what_frees_the_frame_leaves_in_the_return_register_is_not_the_result() {
    let callee = Callee { addr: 0x10c6, code: Some(&[0x82, 0x80]), sig: None, vector: Some(false) };
    let d = dec_with(RV_FIRST_FLOAT, None, &TypeTable::default(), &callee);
    clean(&d);
    assert!(d.text.starts_with("float sub_1000("), "{}", d.text);
    assert!(d.text.contains("return vfmv_f_s(var_10_1v);"), "{}", d.text);
    // The elements are floats, because a float is taken from them.
    assert!(d.text.contains("vfloat32m1_t var_10_1v = vle32_v(arg0, "), "{}", d.text);
    assert!(!d.text.contains("vlenb"), "{}", d.text);

    // A function that returns nothing: neither that size nor what the call left in
    // the float register is a result.
    let callee = Callee { addr: 0x104c, code: Some(&[0x82, 0x80]), sig: None, vector: Some(false) };
    let d = dec_with(RV_STORES_AFTER_CALL, None, &TypeTable::default(), &callee);
    clean(&d);
    assert!(d.text.starts_with("void sub_1000("), "{}", d.text);
    assert!(d.text.contains("vse32_v(var_20_1v, arg0, "), "{}", d.text);
    assert!(!d.text.contains("return"), "{}", d.text);
}

// ---------------------------------------------------------------- rounding

// csrwi vxrm,0; vsetvli zero,a0,e8,m1,ta,ma; vaaddu.vv v10,v8,v9; csrwi vxrm,2;
// vaaddu.vv v8,v8,v9; vsub.vv v8,v10,v8; ret
const RV_VXRM: &[u8] = &[
    0x73, 0x50, 0xa0, 0x00, 0x57, 0x70, 0x05, 0x0c, 0x57, 0xa5, 0x84, 0x22, 0x73, 0x50, 0xa1, 0x00, 0x57, 0xa4, 0x84,
    0x22, 0x57, 0x04, 0xa4, 0x0a, 0x82, 0x80,
];
// fsrmi a1, 1; vsetvli zero, a0, e32, m1, ta, ma; vfmadd.vv v8, v9, v10; fsrm a1; ret
const RV_FRM: &[u8] =
    &[0xf3, 0xd5, 0x20, 0x00, 0x57, 0x70, 0x05, 0x0d, 0x57, 0x94, 0xa4, 0xa2, 0x73, 0x90, 0x25, 0x00, 0x82, 0x80];
// fadd.s fa0, fa0, fa1, rtz; fmul.s fa0, fa0, fa1; ret
const RV_SRM: &[u8] = &[0x53, 0x15, 0xb5, 0x00, 0x53, 0x75, 0xb5, 0x10, 0x82, 0x80];

#[test]
fn fixed_point_operations_take_their_rounding_mode() {
    // The same averaging addition twice, rounding up and rounding down: each says
    // which, so the two are told apart wherever they are printed.
    let d = dec(RV_VXRM);
    clean(&d);
    assert!(
        d.text.contains("return vsub_vv(vaaddu_vv(varg0, varg1, rnu, v1), vaaddu_vv(varg0, varg1, rdn, v1), v1);"),
        "{}",
        d.text
    );
    // Setting the mode is not a statement of its own: like the vector length it is
    // not kept across calls.
    assert!(!d.text.contains("csr"), "{}", d.text);
    // Averaging unsigned elements: that is what the arguments are.
    assert!(d.text.starts_with("vuint8m1_t sub_1000(long arg0, vuint8m1_t varg0, vuint8m1_t varg1)"), "{}", d.text);
}

// fsrmi a1, 2; fcvt.l.d a0, fa0; fadd.d fa1, fa0, fa0; fcvt.l.d a2, fa1; add a0, a0, a2;
// fsrm a1; ret
const RV_FRM_SCALAR: &[u8] = &[
    0xf3, 0x55, 0x21, 0x00, 0x53, 0x75, 0x25, 0xc2, 0xd3, 0x75, 0xa5, 0x02, 0x53, 0xf6, 0x25, 0xc2, 0x32, 0x95, 0x73,
    0x90, 0x25, 0x00, 0x82, 0x80,
];

#[test]
fn scalar_operations_are_named_after_the_mode_the_function_sets() {
    // Rounding down is set for an addition and two conversions to an integer, then
    // the old mode is put back.
    let d = dec(RV_FRM_SCALAR);
    clean(&d);
    assert!(d.text.contains("return __fcvt_l_rdn(farg0) + __fcvt_l_rdn(__fadd_rdn(farg0, farg0));"), "{}", d.text);
    // Where no mode is known the conversion rounds as the control register says.
    // fcvt.l.d a0, fa0; ret
    let d = dec(&[0x53, 0x75, 0x25, 0xc2, 0x82, 0x80]);
    clean(&d);
    assert!(d.text.contains("return __fcvt_l_dyn(farg0);"), "{}", d.text);
}

#[test]
fn floating_point_operations_say_how_they_round_when_the_code_does() {
    // The function sets the rounding mode for one operation and puts the old one
    // back: the operation takes the mode as the intrinsics of C do.
    let d = dec(RV_FRM);
    clean(&d);
    assert!(d.text.contains("return vfmadd_vv_rm(varg0, varg1, varg2, rtz, "), "{}", d.text);
    assert!(d.text.contains("__csrw_frm(__csrrw_frm(1));"), "{}", d.text);
    // A scalar instruction that names a mode of its own is named after it; one that
    // rounds as the control register says is arithmetic.
    let d = dec(RV_SRM);
    clean(&d);
    assert!(d.text.contains("return __fadd_rtz(farg0, farg1) * farg1;"), "{}", d.text);
}

// ---------------------------------------------------------------- half precision

// fadd.h fa0, fa0, fa1; fcvt.s.h fa0, fa0; ret
const RV_HALF: &[u8] = &[0x53, 0x75, 0xb5, 0x04, 0x53, 0x05, 0x25, 0x40, 0x82, 0x80];
// flh fa5,0(a0); fcvt.s.h fa5,fa5; fadd.s fa5,fa5,fa0; fcvt.h.s fa5,fa5; fsh fa5,0(a1); ret
const RV_HALFMIN: &[u8] = &[
    0x87, 0x17, 0x05, 0x00, 0xd3, 0x87, 0x27, 0x40, 0xd3, 0xf7, 0xa7, 0x00, 0xd3, 0xf7, 0x07, 0x44, 0x27, 0x90, 0xf5,
    0x00, 0x82, 0x80,
];
// fcvt.s.h fa5, fa1; fcvt.s.h fa4, fa0; fadd.s fa5, fa4, fa5; fcvt.h.s fa0, fa5; ret
const RV_HALF_ADD: &[u8] =
    &[0xd3, 0x87, 0x25, 0x40, 0x53, 0x07, 0x25, 0x40, 0xd3, 0x77, 0xf7, 0x00, 0x53, 0xf5, 0x07, 0x44, 0x82, 0x80];
// flh fa5, 0(a0); fcvt.s.bf16 fa0, fa5; ret
const RV_BF16: &[u8] = &[0x87, 0x17, 0x05, 0x00, 0x53, 0x85, 0x67, 0x40, 0x82, 0x80];

#[test]
fn half_precision_is_a_float_type() {
    // Zfh: arithmetic in the type itself.
    let d = dec(RV_HALF);
    clean(&d);
    assert!(d.text.starts_with("float sub_1000(_Float16 farg0, _Float16 farg1)"), "{}", d.text);
    assert!(d.text.contains("return (float)(farg0 + farg1);"), "{}", d.text);
    // Zfhmin: loaded, converted, computed with in single precision, converted back.
    let d = dec(RV_HALFMIN);
    clean(&d);
    assert!(d.text.contains("*(_Float16 *)arg1 = (_Float16)((float)*(_Float16 *)arg0 + farg0);"), "{}", d.text);
    // The other sixteen-bit format is told from it by the conversion.
    let d = dec(RV_BF16);
    clean(&d);
    assert!(d.text.contains("return (float)*(__bf16 *)arg0;"), "{}", d.text);
}

#[test]
fn declared_half_precision_parameters_are_bound_to_float_registers() {
    let ty = types();
    let info = function("half_add", ty.half, vec![param("a", ty.half), param("b", ty.half)]);
    let d = dec_with(RV_HALF_ADD, Some(&info), &ty.t, &NoContext);
    clean(&d);
    assert!(d.text.starts_with("_Float16 half_add(_Float16 a, _Float16 b)"), "{}", d.text);
    assert!(d.text.contains("return (_Float16)((float)a + (float)b);"), "{}", d.text);
    let _ = ty.void;
}

// ---------------------------------------------------------------- optional and privileged

// clmul a0, a0, a1; clmulh a1, a0, a1; xor a0, a0, a1; ret
const RV_CLMUL: &[u8] = &[0x33, 0x15, 0xb5, 0x0a, 0xb3, 0x35, 0xb5, 0x0a, 0x2d, 0x8d, 0x82, 0x80];
// amocas.w a1, a2, (a0); amoadd.b a3, a1, (a0); add a0, a1, a3; ret
const RV_CAS: &[u8] = &[0xaf, 0x25, 0xc5, 0x28, 0xaf, 0x06, 0xb5, 0x00, 0x33, 0x85, 0xd5, 0x00, 0x82, 0x80];
// hlv.wu a0, (a0); hsv.d a0, (a1); hfence.vvma a0, a1; sinval.vma a0, a1; sfence.inval.ir; ret
const RV_HYP: &[u8] = &[
    0x73, 0x45, 0x15, 0x68, 0x73, 0xc0, 0xa5, 0x6e, 0x73, 0x00, 0xb5, 0x22, 0x73, 0x00, 0xb5, 0x16, 0x73, 0x00, 0x10,
    0x18, 0x82, 0x80,
];
// vsetivli zero,4,e32,m1,ta,ma; vle32.v v8,(a0); vle32.v v9,(a1); vaesem.vv v8,v9;
// vaesz.vs v8,v9; vse32.v v8,(a0); ret
const RV_AES: &[u8] = &[
    0x57, 0x70, 0x02, 0xcd, 0x07, 0x64, 0x05, 0x02, 0x87, 0xe4, 0x05, 0x02, 0x77, 0x24, 0x91, 0xa2, 0x77, 0xa4, 0x93,
    0xa6, 0x27, 0x64, 0x05, 0x02, 0x82, 0x80,
];

#[test]
fn optional_scalar_extensions_are_named_operations() {
    let d = dec(RV_CLMUL);
    clean(&d);
    assert!(d.text.contains("__clmul(arg0, arg1)") && d.text.contains("__clmulh("), "{}", d.text);
    // Compare and swap: the address, what is expected there, what to put there.
    let d = dec(RV_CAS);
    clean(&d);
    assert!(d.text.contains("__amocas_w(arg0, arg1, arg2)") && d.text.contains("__amoadd_b(arg0, "), "{}", d.text);
}

#[test]
fn what_a_hypervisor_executes_is_named() {
    let d = dec(RV_HYP);
    clean(&d);
    for what in ["__hlv_wu(arg0)", "__hsv_d(arg1, ", "__hfence_vvma(", "__sinval_vma(", "__sfence_inval_ir();"] {
        assert!(d.text.contains(what), "{what}\n{}", d.text);
    }
    let text: Vec<String> = disassemble(Arch::Riscv64, RV_HYP, 0x1000).into_iter().map(|i| i.text).collect();
    assert_eq!(
        text,
        ["hlv.wu a0, (a0)", "hsv.d a0, (a1)", "hfence.vvma a0, a1", "sinval.vma a0, a1", "sfence.inval.ir", "ret"]
    );
}

#[test]
fn vector_cryptography_works_on_its_destination() {
    let d = dec(RV_AES);
    clean(&d);
    // A round takes the state from its destination and a key; the last one takes one
    // key for every group of four elements. Both work on unsigned elements.
    assert!(d.text.contains("vse32_v(vaesz_vs(vaesem_vv(v2, v3, v1), v3, v1), arg0, v1);"), "{}", d.text);
    assert!(d.text.contains("vuint32m1_t v2 = vle32_v(arg0, v1);"), "{}", d.text);
}

// ---------------------------------------------------------------- the rest

// c.sspush ra; addi sp,sp,-16; sd ra,8(sp); jalr a0; addiw a0,a0,1; ld ra,8(sp);
// addi sp,sp,16; sspopchk ra; ret
const RV_SHADOW: &[u8] = &[
    0x81, 0x60, 0x41, 0x11, 0x06, 0xe4, 0x02, 0x95, 0x05, 0x25, 0xa2, 0x60, 0x41, 0x01, 0x73, 0xc0, 0xc0, 0xcd, 0x82,
    0x80,
];
// li a1, 0xd0; vsetvl t0, a0, a1; vle32.v v8, (a2); vadd.vv v8, v8, v8; vse32.v v8, (a3); ret
const RV_VSETVL: &[u8] = &[
    0x93, 0x05, 0x00, 0x0d, 0xd7, 0x72, 0xb5, 0x80, 0x07, 0x64, 0x06, 0x02, 0x57, 0x04, 0x84, 0x02, 0x27, 0xe4, 0x06,
    0x02, 0x82, 0x80,
];
// csrr a0, vlenb; slli a0, a0, 1; ret
const RV_VLENB: &[u8] = &[0x73, 0x25, 0x20, 0xc2, 0x06, 0x05, 0x82, 0x80];
// rdcycle a0; csrr a1, instret; add a0, a0, a1; csrw sscratch, a0; ret
const RV_COUNTERS: &[u8] = &[0x73, 0x25, 0x00, 0xc0, 0xf3, 0x25, 0x20, 0xc0, 0x2e, 0x95, 0x73, 0x10, 0x05, 0x14, 0x82, 0x80];
// ntl.all; sd a1, 0(a0); ret
const RV_NTL: &[u8] = &[0x33, 0x00, 0x50, 0x00, 0x0c, 0xe1, 0x82, 0x80];

#[test]
fn the_return_address_on_the_shadow_stack_is_not_shown() {
    // Pushed on the way in and checked on the way out, like the copy in the frame.
    let d = dec(RV_SHADOW);
    clean(&d);
    assert!(!d.text.contains("sspush") && !d.text.contains("sspopchk"), "{}", d.text);
    assert!(d.text.contains("return (int)(*arg0)() + 1;"), "{}", d.text);
}

#[test]
fn a_type_setting_taken_from_a_register_is_followed_when_the_register_is_known() {
    let d = dec(RV_VSETVL);
    clean(&d);
    assert!(d.text.contains("v1 = vsetvl_e32_m1_ta_ma(arg0);"), "{}", d.text);
    assert!(d.text.contains("vint32m1_t v2 = vle32_v(arg2, v1);"), "{}", d.text);
    assert!(!d.text.contains("_keep"), "{}", d.text);
}

#[test]
fn control_and_status_registers_read_as_what_they_are() {
    // The length of a vector register is a value, not an event.
    let d = dec(RV_VLENB);
    clean(&d);
    assert!(d.text.contains("return __vlenb() << 1;"), "{}", d.text);
    let d = dec(RV_COUNTERS);
    clean(&d);
    for what in ["__rdcycle()", "__rdinstret()", "__csrw_sscratch("] {
        assert!(d.text.contains(what), "{what}\n{}", d.text);
    }
    // The hint that what is stored next will not be used soon stays where it is.
    let d = dec(RV_NTL);
    clean(&d);
    let hint = d.text.find("__ntl_all();").unwrap_or_else(|| panic!("{}", d.text));
    assert!(hint < d.text.find("*(long *)arg0 = arg1;").unwrap_or(0), "{}", d.text);
}
