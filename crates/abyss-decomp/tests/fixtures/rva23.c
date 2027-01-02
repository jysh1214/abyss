// One small function for every kind of instruction the RVA23 profile adds to RV64GC
// outside the vector extension, so that each gets lifted, decompiled and run by the
// differential test. Built with -march=rva23u64 (see build.sh); the same file built
// for the host with -DHOST_CHECK prints the results the test expects.
#include <stdint.h>
#include <math.h>

#define N __attribute__((noinline))

// Zbb: logic with a complement, counting, min/max, extension, rotation, bytes
N uint64_t b_andn(uint64_t a, uint64_t b) { return a & ~b; }
N uint64_t b_orn(uint64_t a, uint64_t b) { return a | ~b; }
N uint64_t b_xnor(uint64_t a, uint64_t b) { return ~(a ^ b); }
N int b_clz(uint64_t a) { return a ? __builtin_clzll(a) : 64; }
N int b_ctz(uint64_t a) { return a ? __builtin_ctzll(a) : 64; }
N int b_cpop(uint64_t a) { return __builtin_popcountll(a); }
N int b_clzw(uint32_t a) { return a ? __builtin_clz(a) : 32; }
N int b_ctzw(uint32_t a) { return a ? __builtin_ctz(a) : 32; }
N int b_cpopw(uint32_t a) { return __builtin_popcount(a); }
N int64_t b_max(int64_t a, int64_t b) { return a > b ? a : b; }
N int64_t b_min(int64_t a, int64_t b) { return a < b ? a : b; }
N uint64_t b_maxu(uint64_t a, uint64_t b) { return a > b ? a : b; }
N uint64_t b_minu(uint64_t a, uint64_t b) { return a < b ? a : b; }
N int64_t b_sextb(int64_t a) { return (int8_t)a; }
N int64_t b_sexth(int64_t a) { return (int16_t)a; }
N uint64_t b_zexth(uint64_t a) { return (uint16_t)a; }
N uint64_t b_rol(uint64_t a, unsigned n) { return (a << (n & 63)) | (a >> (-n & 63)); }
N uint64_t b_ror(uint64_t a, unsigned n) { return (a >> (n & 63)) | (a << (-n & 63)); }
N uint64_t b_rori(uint64_t a) { return (a >> 13) | (a << 51); }
N uint32_t b_rolw(uint32_t a, unsigned n) { return (a << (n & 31)) | (a >> (-n & 31)); }
N uint32_t b_rorw(uint32_t a, unsigned n) { return (a >> (n & 31)) | (a << (-n & 31)); }
N uint32_t b_roriw(uint32_t a) { return (a >> 7) | (a << 25); }
N uint64_t b_rev8(uint64_t a) { return __builtin_bswap64(a); }
N uint64_t b_orcb(uint64_t a) {
#ifdef __riscv
    return __builtin_riscv_orc_b_64(a);
#else
    uint64_t r = 0;
    for (int i = 0; i < 8; i++)
        if ((a >> (8 * i)) & 0xff)
            r |= 0xffull << (8 * i);
    return r;
#endif
}

// Zbs: single bits
N uint64_t b_bclr(uint64_t a, unsigned n) { return a & ~(1ull << (n & 63)); }
N uint64_t b_bext(uint64_t a, unsigned n) { return (a >> (n & 63)) & 1; }
N uint64_t b_binv(uint64_t a, unsigned n) { return a ^ (1ull << (n & 63)); }
N uint64_t b_bset(uint64_t a, unsigned n) { return a | (1ull << (n & 63)); }
N uint64_t b_bclri(uint64_t a) { return a & ~(1ull << 40); }
N uint64_t b_bexti(uint64_t a) { return (a >> 40) & 1; }
N uint64_t b_binvi(uint64_t a) { return a ^ (1ull << 40); }
N uint64_t b_bseti(uint64_t a) { return a | (1ull << 40); }

// Zba: shifted and zero-extended additions
N uint64_t b_sh1add(uint64_t a, uint64_t b) { return b + (a << 1); }
N uint64_t b_sh2add(uint64_t a, uint64_t b) { return b + (a << 2); }
N uint64_t b_sh3add(uint64_t a, uint64_t b) { return b + (a << 3); }
N uint64_t b_adduw(uint32_t a, uint64_t b) { return b + a; }
N uint64_t b_sh1adduw(uint32_t a, uint64_t b) { return b + ((uint64_t)a << 1); }
N uint64_t b_sh2adduw(uint32_t a, uint64_t b) { return b + ((uint64_t)a << 2); }
N uint64_t b_sh3adduw(uint32_t a, uint64_t b) { return b + ((uint64_t)a << 3); }
N uint64_t b_slliuw(uint32_t a) { return (uint64_t)a << 5; }

// Zicond: a choice without a branch
N uint64_t b_select(uint64_t c, uint64_t a, uint64_t b) { return c ? a : b; }
N uint64_t b_keep_if(uint64_t c, uint64_t a) { return c ? a : 0; }
N uint64_t b_add_if(uint64_t c, uint64_t a, uint64_t b) { return a + (c ? b : 0); }

// Zcb: bytes and halfwords at small offsets, in compressed instructions
N unsigned b_bytes(const uint8_t *p) { return p[1] + p[2] * 3; }
N int b_halves(const int16_t *p, const uint16_t *q) { return p[1] - q[0]; }
N void b_store(uint8_t *p, uint16_t *q, int v) { p[3] = v; q[1] = v * 2; }
N unsigned b_not_mul(unsigned a, unsigned b) { return ~a * b; }

// Zfa: constants without a load, rounding, and minimum / maximum that keep a NaN
N double f_consts(double x) { return x * 0.5 + 16.0; }
N double f_floor(double x) { return floor(x); }
N double f_ceil(double x) { return ceil(x); }
N double f_trunc(double x) { return trunc(x); }
N double f_round(double x) { return round(x); }
N double f_even(double x) { return __builtin_roundeven(x); }
N double f_minimum(double a, double b) {
#ifdef __riscv
    double r;
    __asm__("fminm.d %0, %1, %2" : "=f"(r) : "f"(a), "f"(b));
    return r;
#else
    return a != a || b != b ? NAN : a < b ? a : b;
#endif
}
N double f_maximum(double a, double b) {
#ifdef __riscv
    double r;
    __asm__("fmaxm.d %0, %1, %2" : "=f"(r) : "f"(a), "f"(b));
    return r;
#else
    return a != a || b != b ? NAN : a > b ? a : b;
#endif
}
N int f_lesseq(double a, double b) { return __builtin_islessequal(a, b); }
N int f_less(double a, double b) { return __builtin_isless(a, b); }

// Zfhmin: half precision is loaded, stored and converted; its arithmetic is done in
// single precision and rounded back
N double f_half(double a) {
    _Float16 h = a;
    return h;
}
N double f_half_sum(double a, double b) {
    _Float16 x = a, y = b;
    _Float16 r = x + y;
    return r;
}
N double f_half_scale(double a, double b) {
    _Float16 x = a;
    _Float16 r = x * (_Float16)b - (_Float16)0.5;
    return r;
}
N int f_half_less(double a, double b) { return (_Float16)a < (_Float16)b; }
N long f_half_int(double a) { return (long)(_Float16)a; }
N double h_load(const _Float16 *p) { return p[1]; }
N void h_store(_Float16 *p, double v) { p[2] = v; }

#ifdef HOST_CHECK
#include <stdio.h>
// name <TAB> arguments <TAB> I or F <TAB> value
#define U(name, ...) printf("%s\t%s\tI\t%llu\n", #name, #__VA_ARGS__, (unsigned long long)name(__VA_ARGS__))
#define D(name, ...) printf("%s\t%s\tF\t%.17g\n", #name, #__VA_ARGS__, (double)name(__VA_ARGS__))
int main(void) {
#include "rva23_cases.h"
    return 0;
}
#else
int main(int argc, char **argv) {
    (void)argv;
    return (int)(b_andn(argc, 3) + b_select(argc, 1, 2));
}
#endif
