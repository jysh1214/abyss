// The calls the differential test makes (src/interp_tests.rs,
// `rva23_computes_what_the_host_computes`). Included by rva23.c when it is built for
// the host, to print what they return into rva23.expect.
U(b_andn, 0xff00ff00ff00ff00ull, 0x0ff00ff00ff00ff0ull);
U(b_orn, 0x1234, 0xffffffffffff0000ull);
U(b_xnor, 0xf0f0, 0xff00);
U(b_clz, 1); U(b_clz, 0); U(b_clz, 0x0000100000000000ull);
U(b_ctz, 0x8000); U(b_ctz, 0);
U(b_cpop, 0xf0f0f0f0f0f0f0f1ull);
U(b_clzw, 0x10000); U(b_clzw, 0);
U(b_ctzw, 0x80000000u); U(b_ctzw, 0);
U(b_cpopw, 0xffff0001u);
U(b_max, -5, 3); U(b_min, -5, 3);
U(b_maxu, -5, 3); U(b_minu, -5, 3);
U(b_sextb, 0x1f0); U(b_sexth, 0x18000); U(b_zexth, 0xabcd1234ull);
U(b_rol, 0x8000000000000001ull, 4); U(b_ror, 0x8000000000000001ull, 4);
U(b_rori, 0x123456789abcdef0ull);
U(b_rolw, 0x80000001u, 4); U(b_rorw, 0x80000001u, 4); U(b_roriw, 0x12345678u);
U(b_rev8, 0x0102030405060708ull);
U(b_orcb, 0x0100000000ff0010ull);
U(b_bclr, 0xffffffffffffffffull, 63); U(b_bext, 0x8000, 15); U(b_bext, 0x8000, 14);
U(b_binv, 0, 33); U(b_bset, 1, 62);
U(b_bclri, 0xffffffffffffffffull); U(b_bexti, 0x10000000000ull);
U(b_binvi, 0); U(b_bseti, 5);
U(b_sh1add, 7, 100); U(b_sh2add, 7, 100); U(b_sh3add, 7, 100);
U(b_adduw, 0xffffffffu, 1); U(b_sh1adduw, 0xffffffffu, 1);
U(b_sh2adduw, 0x80000000u, 3); U(b_sh3adduw, 0x80000000u, 3);
U(b_slliuw, 0xf0000000u);
U(b_select, 0, 11, 22); U(b_select, 9, 11, 22);
U(b_keep_if, 0, 77); U(b_keep_if, 1, 77);
U(b_add_if, 0, 5, 6); U(b_add_if, 2, 5, 6);
U(b_not_mul, 0xfffffff0u, 3);
D(f_consts, 3.0);
D(f_floor, -2.5); D(f_ceil, -2.5); D(f_trunc, -2.5); D(f_round, -2.5); D(f_even, -2.5);
D(f_round, 2.5); D(f_even, 2.5); D(f_even, 3.5);
D(f_minimum, 1.0, -2.0); D(f_maximum, 1.0, -2.0);
U(f_lesseq, 1.0, 1.0); U(f_lesseq, 2.0, 1.0); U(f_less, 1.0, 1.0); U(f_less, 0.5, 1.0);
