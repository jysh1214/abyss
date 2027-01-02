// The calls the differential test makes (src/interp_tests.rs,
// `rva23_options_compute_what_the_host_computes`). Included by rva23opt.c when it is
// built for the host, to print what they return into rva23opt.expect.
U(c_clmul, 0x3, 0x3); U(c_clmul, 0xffffffffffffffffull, 0xffffffffffffffffull);
U(c_clmul, 0x8000000000000001ull, 0x1b);
U(c_clmulh, 0x3, 0x3); U(c_clmulh, 0xffffffffffffffffull, 0xffffffffffffffffull);
U(c_clmulh, 0x8000000000000001ull, 0x1b);
U(c_clmulr, 0x3, 0x3); U(c_clmulr, 0xffffffffffffffffull, 0xffffffffffffffffull);
U(c_clmulr, 0x8000000000000001ull, 0x1b);
D(f_add, 1.5, 2.25); D(f_add, 2049.0, 1.0); D(f_add, 0.1, 0.2); D(f_add, 65504.0, 65504.0);
D(f_arith, 7.0, 2.0, 3.0); D(f_arith, 1.0, 3.0, 0.1);
D(f_sqrt, 2.0); D(f_sqrt, 6.25); D(f_sqrt, 1e-7);
D(f_fma, 1.5, 2.5, 0.25); D(f_fma, 3.0, 3.0, -9.0);
D(f_consts, 4.0); D(f_consts, 0.1);
D(f_min, 1.0, -2.0); D(f_min, 0.5, 0.25);
D(f_neg_abs, 3.5); D(f_neg_abs, -0.1);
U(f_less, 1.0, 1.0001); U(f_less, 1.0, 1.01); U(f_less, -2.0, -3.0);
U(f_to_int, -7.9); U(f_to_int, 65504.0); U(f_to_int, 0.99);
D(i_to_half, 12345); D(i_to_half, -100000); D(i_to_half, 2049);
D(u_to_half, 4097u); D(u_to_half, 7u);
D(f_bf16, 1.0); D(f_bf16, 0.1); D(f_bf16, 3.1415927); D(f_bf16, -1e30); D(f_bf16, 1.00390625);
U(a_add8, 250, 10); U(a_add8, 1, 2);
U(a_swap16, 0x1234, 0xabcd);
U(a_and8, 0xf3, 0x3c); U(a_or16, 0x0f00, 0x00f1); U(a_xor8, 0xff, 0x0f);
U(a_max8, 0x80, 0x7f); U(a_max8, 5, 3); U(a_minu16, 0x8000, 0x7fff); U(a_minu16, 3, 9);
U(a_cas32, 5, 5, 9); U(a_cas32, 5, 6, 9); U(a_cas32, 0xffffffffu, 0xffffffffu, 1);
U(a_cas64, 5, 5, 9); U(a_cas64, 0x123456789abcdefull, 0, 1);
U(a_cas8, 0x85, 0x85, 0x7f); U(a_cas8, 0x85, 0x05, 0x7f);
U(a_cas16, 0x8005, 0x8005, 0xffff); U(a_cas16, 1, 2, 3);
