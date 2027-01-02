//! Instructions beyond the base sets: AVX and AVX-512 with the mask registers, x87,
//! system instructions, and the RISC-V vector extension. Hand-assembled snippets
//! (llvm-mc), no context.

use abyss_decomp::*;

fn dec(arch: Arch, code: &[u8]) -> Decompiled {
    decompile(
        arch,
        code,
        0x1000,
        None,
        &TypeTable::default(),
        &NoContext,
        &Options::default(),
    )
}

const AVX2: &[u8] = &[0xc5, 0xfe, 0x6f, 0x0f, 0xc5, 0xf5, 0x74, 0x0e, 0xc5, 0xfd, 0xd7, 0xc1, 0xc5, 0xf8, 0x77, 0xc3];
const EVEX: &[u8] = &[0x62, 0xe1, 0xfe, 0x48, 0x6f, 0x07, 0x62, 0xf1, 0x7d, 0x40, 0x74, 0x0e, 0xc4, 0xe1, 0xfb, 0x93, 0xc1, 0xc3];
const MASKED: &[u8] = &[0xc4, 0xe1, 0xfb, 0x92, 0xca, 0x62, 0xf1, 0x7f, 0xc9, 0x6f, 0x07, 0x62, 0xf1, 0x7f, 0x49, 0x7f, 0x06, 0xc5, 0xf8, 0x77, 0xc3];
const KOR: &[u8] = &[0xc5, 0xfb, 0x92, 0xcf, 0xc5, 0xfb, 0x92, 0xd6, 0xc4, 0xe1, 0xf9, 0x98, 0xca, 0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3];
const X87ADD: &[u8] = &[0xdb, 0x6c, 0x24, 0x08, 0xdb, 0x6c, 0x24, 0x18, 0xde, 0xc1, 0xc3];
const X87INT: &[u8] = &[0xdb, 0x6c, 0x24, 0x08, 0xd9, 0x7c, 0x24, 0xfe, 0x0f, 0xb7, 0x44, 0x24, 0xfe, 0x0d, 0x00, 0x0c, 0x00, 0x00, 0x66, 0x89, 0x44, 0x24, 0xfc, 0xd9, 0x6c, 0x24, 0xfc, 0xdf, 0x7c, 0x24, 0xf0, 0xd9, 0x6c, 0x24, 0xfe, 0x48, 0x8b, 0x44, 0x24, 0xf0, 0xc3];
const CPUID: &[u8] = &[0x89, 0xf8, 0x31, 0xc9, 0x0f, 0xa2, 0x89, 0xd8, 0xc3];
const DIV8: &[u8] = &[0x40, 0x0f, 0xb6, 0xc7, 0x40, 0xf6, 0xf6, 0x0f, 0xb6, 0xc4, 0xc3];
const LEA32: &[u8] = &[0x67, 0x8d, 0x47, 0xff, 0xc3];
const VEXADD: &[u8] = &[0xc5, 0xfb, 0x58, 0xc1, 0xc4, 0xe2, 0xf1, 0xa9, 0xc2, 0xc3];
const PTEST: &[u8] = &[0x66, 0x0f, 0x38, 0x17, 0xc1, 0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3];
const XTEST: &[u8] = &[0x0f, 0x01, 0xd6, 0x0f, 0x95, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3];
const X87SW: &[u8] = &[0xdb, 0x6c, 0x24, 0x08, 0xd9, 0xe5, 0xdf, 0xe0, 0xdd, 0xd8, 0xc3];
const RV_MEMCPY: &[u8] = &[0x2a, 0x87, 0xd7, 0x76, 0x36, 0x0c, 0x07, 0x80, 0x05, 0x02, 0x15, 0x8e, 0xb6, 0x95, 0x27, 0x00, 0x07, 0x02, 0x36, 0x97, 0x7d, 0xf6, 0x82, 0x80];

const RV_MASKED: &[u8] = &[
    0x57, 0x74, 0x10, 0x0d, 0x57, 0x76, 0x76, 0x0c, 0x07, 0x05, 0x05, 0x02, 0x57, 0x70, 0x10,
    0x01, 0x57, 0xb4, 0x80, 0x00, 0x27, 0xe4, 0x05, 0x02, 0x82, 0x80,
];

/// A context that knows one thing: whether functions take or return vectors.
struct VectorCall(Option<bool>);

impl Context for VectorCall {
    fn symbol_at(&self, _addr: u64) -> Option<String> {
        None
    }
    fn symbol_containing(&self, _addr: u64) -> Option<(String, u64)> {
        None
    }
    fn read(&self, _addr: u64, _len: usize) -> Option<Vec<u8>> {
        None
    }
    fn signature_at(&self, _addr: u64) -> Option<Signature> {
        None
    }
    fn line_at(&self, _addr: u64) -> Option<u32> {
        None
    }
    fn vector_call_at(&self, _addr: u64) -> Option<bool> {
        self.0
    }
}

fn clean(d: &Decompiled) {
    assert_eq!(d.stats.unlifted, 0, "{}", d.text);
    assert!(!d.text.contains("__asm"), "{}", d.text);
    assert!(d.warnings.is_empty(), "{:?}\n{}", d.warnings, d.text);
}

#[test]
fn avx2_loads_and_named_operations_are_256_bits_wide() {
    // vmovdqu ymm1,[rdi]; vpcmpeqb ymm1,ymm1,[rsi]; vpmovmskb eax,ymm1; vzeroupper; ret
    let d = dec(Arch::X86_64, AVX2);
    clean(&d);
    assert!(
        d.text.contains("return vpmovmskb_256(vpcmpeqb_256(*(__m256 *)arg0, *(__m256 *)arg1));"),
        "{}",
        d.text
    );
}

#[test]
fn a_comparison_into_a_mask_register_is_an_integer() {
    // vmovdqu64 zmm16,[rdi]; vpcmpeqb k1,zmm16,[rsi]; kmovq rax,k1; ret
    let d = dec(Arch::X86_64, EVEX);
    clean(&d);
    assert!(
        d.text.contains("return vpcmpeqb_512(*(__m512 *)arg0, *(__m512 *)arg1);"),
        "{}",
        d.text
    );
}

#[test]
fn masked_operations_name_their_mask() {
    // kmovq k1,rdx; vmovdqu8 zmm0{k1}{z},[rdi]; vmovdqu8 [rsi]{k1},zmm0; vzeroupper; ret
    let d = dec(Arch::X86_64, MASKED);
    clean(&d);
    // Zeroing: the mask comes first. A masked store writes only what the mask selects,
    // so it is not an assignment to memory.
    assert!(d.text.contains("vmovdqu8_512_maskz(arg2, *(__m512 *)arg0)"), "{}", d.text);
    assert!(d.text.contains("vmovdqu8_512_mask_store(arg1, arg2, "), "{}", d.text);
    assert!(!d.text.contains("*(__m512 *)arg1 ="), "{}", d.text);
}

#[test]
fn kortest_sets_the_carry_when_every_bit_is_set() {
    // kmovd k1,edi; kmovd k2,esi; kortestd k1,k2; setb al; movzx eax,al; ret
    let d = dec(Arch::X86_64, KOR);
    clean(&d);
    assert!(d.text.contains("return (arg0 | arg1) == -1;"), "{}", d.text);
}

#[test]
fn x87_arithmetic_is_long_double_arithmetic() {
    // fld tbyte [rsp+8]; fld tbyte [rsp+24]; faddp; ret
    let d = dec(Arch::X86_64, X87ADD);
    clean(&d);
    assert!(d.text.starts_with("long double sub_1000(long double arg_8, long double arg_18)"), "{}", d.text);
    assert!(d.text.contains("return arg_8 + arg_18;"), "{}", d.text);
}

#[test]
fn x87_rounding_stays_between_the_changes_of_the_control_word() {
    // The way compilers truncate without SSE3: fnstcw; set the rounding bits; fldcw;
    // fistp; fldcw with the old word.
    let d = dec(Arch::X86_64, X87INT);
    clean(&d);
    let pos = |what: &str| d.text.find(what).unwrap_or_else(|| panic!("{what}\n{}", d.text));
    let set = pos("__fldcw(var_2 | 0xc00);");
    let round = pos("rintl(arg_8)");
    let restore = pos("__fldcw(var_2);");
    assert!(set < round && round < restore, "{}", d.text);
}

#[test]
fn x87_status_word_comes_from_the_instruction_that_set_it() {
    // fld tbyte [rsp+8]; fxam; fnstsw ax; fstp st(0); ret
    let d = dec(Arch::X86_64, X87SW);
    clean(&d);
    assert!(d.text.contains("__fxam(arg_8)"), "{}", d.text);
}

#[test]
fn cpuid_results_are_four_values_of_one_query() {
    // mov eax,edi; xor ecx,ecx; cpuid; mov eax,ebx; ret
    let d = dec(Arch::X86_64, CPUID);
    clean(&d);
    assert!(d.text.contains("return __cpuid_ebx(arg0, 0);"), "{}", d.text);
    // The three results nobody reads are not shown.
    assert!(!d.text.contains("__cpuid_eax"), "{}", d.text);
}

#[test]
fn byte_division_leaves_quotient_and_remainder() {
    // movzx eax,dil; div sil; movzx eax,ah; ret
    let d = dec(Arch::X86_64, DIV8);
    clean(&d);
    assert!(d.text.contains('%') && !d.text.contains(">> 8"), "{}", d.text);
}

#[test]
fn address_arithmetic_in_32_bits() {
    // lea eax,[edi-1]; ret
    let d = dec(Arch::X86_64, LEA32);
    clean(&d);
    assert!(d.text.contains("return arg0 - 1;"), "{}", d.text);
}

#[test]
fn avx_scalar_arithmetic_is_arithmetic() {
    // vaddsd xmm0,xmm0,xmm1; vfmadd213sd xmm0,xmm1,xmm2; ret
    let d = dec(Arch::X86_64, VEXADD);
    clean(&d);
    assert!(d.text.contains("return fma(farg1, farg0 + farg1, farg2);"), "{}", d.text);
}

#[test]
fn tests_that_only_set_flags_become_named_conditions() {
    // ptest xmm0,xmm1; sete al; movzx eax,al; ret
    let d = dec(Arch::X86_64, PTEST);
    clean(&d);
    assert!(d.text.contains("return ptest_zf(farg0, farg1);"), "{}", d.text);
    // xtest; setne al; movzx eax,al; ret
    let d = dec(Arch::X86_64, XTEST);
    clean(&d);
    assert!(d.text.contains("return _xtest() != 0;"), "{}", d.text);
}

#[test]
fn riscv_vector_loop_is_a_loop_of_named_operations() {
    // memcpy of the C library: mv a4,a0; L: vsetvli a3,a2,e8,m8,ta,ma; vle8.v v0,(a1);
    // sub a2,a2,a3; add a1,a1,a3; vse8.v v0,(a4); add a4,a4,a3; bnez a2,L; ret
    let d = dec(Arch::Riscv64, RV_MEMCPY);
    clean(&d);
    assert!(d.text.contains("do {") && d.text.contains("} while (arg2 != 0);"), "{}", d.text);
    // The type setting is in the name, its result is the vl the operations take.
    assert!(d.text.contains("v1 = vsetvli_e8_m8_ta_ma(arg2);"), "{}", d.text);
    assert!(d.text.contains("= vle8_v(arg1, v1);"), "{}", d.text);
    assert!(d.text.contains("vse8_v(v2, arg0, v1);"), "{}", d.text);
}

#[test]
fn riscv_vector_result_takes_the_old_destination_only_where_it_is_kept() {
    // vsetvli s0,zero,e32,m2,ta,ma; vsetvli a2,a2,e8,mf2,ta,ma; vle8.v v10,(a0);
    // vsetvli zero,zero,e32,m2,tu,mu; vadd.vi v8,v8,1,v0.t; vse32.v v8,(a1); ret
    let d = dec(Arch::Riscv64, RV_MASKED);
    assert_eq!(d.stats.unlifted, 0, "{}", d.text);
    // Under "ta, ma" nothing of the destination is kept: the load has no old value.
    assert!(d.text.contains("vle8_v(arg0, v1)"), "{}", d.text);
    // Same vl, new element type, and from here on elements are kept (tu, mu): the
    // masked add takes v8 as it was, the mask v0 and the vl.
    assert!(d.text.contains("v2 = vtype_e32_m2_tu_mu(v1);"), "{}", d.text);
    // v8 and v0 come from the caller: they are where the first vector argument and
    // the first mask argument arrive.
    assert!(d.text.contains("vadd_vi_keep_m(varg0, varg0, 1, vmask, v2)"), "{}", d.text);
    // The instructions that take them say what they are: a mask of a bit for each
    // sixteen of a register, and 32-bit elements in groups of two registers.
    assert!(d.text.contains("vbool16_t vmask, vint32m2_t varg0)"), "{}", d.text);
    assert!(d.warnings.is_empty(), "{:?}", d.warnings);
    // Of a function known to take no vectors they are registers nobody set, and the
    // output says so. Keeping part of such a destination keeps nothing in particular:
    // the operation is shown without it.
    let d = decompile(
        Arch::Riscv64,
        RV_MASKED,
        0x1000,
        None,
        &TypeTable::default(),
        &VectorCall(Some(false)),
        &Options::default(),
    );
    assert!(d.text.contains("vadd_vi_m(v8, 1, v0, v2)"), "{}", d.text);
    assert!(d.warnings.iter().any(|w| w.contains("reads register v8")), "{:?}", d.warnings);
}

const RV_PART: &[u8] = &[
    0xd7, 0x75, 0x15, 0x0d, 0x07, 0x64, 0x06, 0x02, 0x57, 0xf0, 0x05, 0x0d, 0xa7, 0xe4, 0x06,
    0x02, 0x82, 0x80,
];
const RV_GRP: &[u8] = &[
    0xd7, 0x75, 0x05, 0x0d, 0x07, 0x64, 0x06, 0x02, 0x87, 0xe4, 0x06, 0x02, 0x57, 0xf0, 0x15,
    0x0d, 0x27, 0x64, 0x07, 0x02, 0x82, 0x80,
];
const RV_ACC: &[u8] = &[
    0xd7, 0x76, 0x10, 0x0d, 0x57, 0x34, 0x00, 0x5e, 0xd7, 0xf6, 0x15, 0x0d, 0x07, 0x65, 0x05,
    0x02, 0x57, 0x04, 0x85, 0x02, 0x95, 0x8d, 0x33, 0xc5, 0xa6, 0x20, 0xfd, 0xf5, 0x27, 0x64,
    0x06, 0x02, 0x82, 0x80,
];
const RV_SEL: &[u8] = &[0xb3, 0xf5, 0xc5, 0x0e, 0x33, 0x55, 0xc5, 0x0e, 0x4d, 0x8d, 0x82, 0x80];
const RV_IDX: &[u8] = &[0x3b, 0xe5, 0xa5, 0x20, 0x08, 0x61, 0x82, 0x80];
const RV_HINTS: &[u8] = &[
    0x0f, 0x20, 0x45, 0x00, 0x13, 0xe0, 0x35, 0x02, 0x0f, 0x00, 0x00, 0x01, 0x33, 0x00, 0x20,
    0x00, 0x73, 0x00, 0xd0, 0x00, 0x82, 0x80,
];
const RV_MOP: &[u8] = &[0x73, 0xc5, 0xc5, 0x81, 0x82, 0x80];

#[test]
fn riscv_register_of_a_group_read_alone_is_a_part_of_the_group() {
    // vsetvli a1,a0,e32,m2,ta,ma; vle32.v v8,(a2)   -- loads the group v8, v9
    // vsetvli zero,a1,e32,m1,ta,ma; vse32.v v9,(a3) -- stores v9 alone; ret
    let d = dec(Arch::Riscv64, RV_PART);
    clean(&d);
    // What is stored is the second register of what was loaded, not whatever v9
    // held before.
    assert!(d.text.contains("vse32_v(__vpart(vle32_v(arg2, v1), 1), arg3, "), "{}", d.text);
}

#[test]
fn riscv_group_made_of_registers_written_one_by_one_is_shown_as_made_of_them() {
    // vsetvli a1,a0,e32,m1,ta,ma; vle32.v v8,(a2); vle32.v v9,(a3)
    // vsetvli zero,a1,e32,m2,ta,ma; vse32.v v8,(a4) -- stores the group v8, v9; ret
    let d = dec(Arch::Riscv64, RV_GRP);
    clean(&d);
    assert_eq!(d.text.matches("vle32_v(").count(), 2, "{}", d.text);
    assert!(d.text.contains("vse32_v(__vgroup("), "{}", d.text);
}

#[test]
fn riscv_group_carried_around_a_loop_is_one_value() {
    // An accumulator of two registers (e32, m2): v8 = 0; loop { v8 += load }; store v8.
    let d = dec(Arch::Riscv64, RV_ACC);
    clean(&d);
    assert!(!d.text.contains("__vgroup") && !d.text.contains("__vpart"), "{}", d.text);
    assert!(d.text.contains("vadd_vv(") && d.text.contains("do {"), "{}", d.text);
}

#[test]
fn riscv_conditional_zeroing_pair_is_a_choice() {
    // czero.nez a1,a1,a2; czero.eqz a0,a0,a2; or a0,a0,a1; ret
    let d = dec(Arch::Riscv64, RV_SEL);
    clean(&d);
    assert!(d.text.contains("return arg2 != 0 ? arg0 : arg1;"), "{}", d.text);
}

#[test]
fn riscv_shifted_add_of_a_32_bit_index() {
    // sh3add.uw a0,a1,a0; ld a0,0(a0); ret
    let d = dec(Arch::Riscv64, RV_IDX);
    clean(&d);
    // Only the low 32 bits of the index count: it is an unsigned int, widened.
    assert!(d.text.contains("unsigned int arg1)"), "{}", d.text);
    assert!(d.text.contains("arg0 + ((unsigned long)arg1 << 3)"), "{}", d.text);
}

#[test]
fn riscv_hints_and_cache_operations_are_named_statements() {
    // cbo.zero (a0); prefetch.w 32(a1); pause; ntl.p1; wrs.nto; ret
    let d = dec(Arch::Riscv64, RV_HINTS);
    clean(&d);
    for what in [
        "__cbo_zero(arg0);",
        "__builtin_prefetch(arg1 + 32, 1);",
        "__builtin_riscv_pause();",
        "__ntl_p1();",
        "__wrs_nto();",
    ] {
        assert!(d.text.contains(what), "{what}\n{}", d.text);
    }
    // The public spelling of the disassembly names the hints.
    let text: Vec<String> = disassemble(Arch::Riscv64, RV_HINTS, 0x1000)
        .into_iter()
        .map(|i| i.text)
        .collect();
    assert_eq!(
        text,
        ["cbo.zero (a0)", "prefetch.w 32(a1)", "pause", "ntl.p1", "wrs.nto", "ret"]
    );
}

#[test]
fn riscv_may_be_operation_keeps_its_operands() {
    // mop.r.0 a0,a1; ret
    let d = dec(Arch::Riscv64, RV_MOP);
    clean(&d);
    assert!(d.text.contains("return __mop_r_0(arg1);"), "{}", d.text);
}
