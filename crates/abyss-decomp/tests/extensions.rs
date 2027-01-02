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
    assert!(d.text.contains("vadd_vi_keep_m(v8, v8, 1, v0, v2)"), "{}", d.text);
    // v8 and v0 come from the caller, and the output says so.
    assert!(d.warnings.iter().any(|w| w.contains("reads register v8")), "{:?}", d.warnings);
}
