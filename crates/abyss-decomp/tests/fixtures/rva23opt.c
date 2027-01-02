// One small function for every kind of scalar instruction the RVA23 profile leaves
// optional, so that each gets lifted, decompiled and run by the differential test:
// carry-less multiplication (Zbc), half precision arithmetic (Zfh), the other
// sixteen-bit float format (Zfbfmin), atomics on bytes and halfwords (Zabha) and
// compare-and-swap (Zacas). Built with those extensions switched on (see build.sh);
// the same file built for the host with -DHOST_CHECK prints the results the test
// expects.
#include <stdint.h>
#include <string.h>

#define N __attribute__((noinline))

// Zbc: multiplication without carries (of polynomials over two elements)
N uint64_t c_clmul(uint64_t a, uint64_t b) {
#ifdef __riscv
    return __builtin_riscv_clmul_64(a, b);
#else
    uint64_t r = 0;
    for (int i = 0; i < 64; i++)
        if ((b >> i) & 1)
            r ^= a << i;
    return r;
#endif
}
N uint64_t c_clmulh(uint64_t a, uint64_t b) {
#ifdef __riscv
    return __builtin_riscv_clmulh_64(a, b);
#else
    uint64_t r = 0;
    for (int i = 1; i < 64; i++)
        if ((b >> i) & 1)
            r ^= a >> (64 - i);
    return r;
#endif
}
N uint64_t c_clmulr(uint64_t a, uint64_t b) {
#ifdef __riscv
    return __builtin_riscv_clmulr_64(a, b);
#else
    uint64_t r = 0;
    for (int i = 0; i < 64; i++)
        if ((b >> i) & 1)
            r ^= a >> (63 - i);
    return r;
#endif
}

// Zfh: arithmetic in half precision. Every operation is assigned to a variable of
// the type, so that a compiler that computes wider rounds where the machine does.
N double f_add(double a, double b) {
    _Float16 x = a, y = b;
    _Float16 r = x + y;
    return r;
}
N double f_arith(double a, double b, double c) {
    _Float16 x = a, y = b, z = c;
    _Float16 d = x - y;
    _Float16 m = d * z;
    _Float16 r = m / y;
    return r;
}
N double f_sqrt(double a) {
    _Float16 x = a;
#ifdef __riscv
    _Float16 r;
    __asm__("fsqrt.h %0, %1" : "=f"(r) : "f"(x));
#else
    // A single has enough digits for the root to round to the same half.
    _Float16 r = __builtin_sqrtf((float)x);
#endif
    return r;
}
N double f_fma(double a, double b, double c) {
    _Float16 x = a, y = b, z = c;
#ifdef __riscv
    _Float16 r;
    __asm__("fmadd.h %0, %1, %2, %3" : "=f"(r) : "f"(x), "f"(y), "f"(z));
#else
    _Float16 r = __builtin_fma((double)x, (double)y, (double)z);
#endif
    return r;
}
N double f_consts(double a) {
    _Float16 x = a;
    _Float16 m = x * (_Float16)0.75;
    _Float16 r = m + (_Float16)2.5;
    return r;
}
N double f_min(double a, double b) {
    _Float16 x = a, y = b;
#ifdef __riscv
    _Float16 r;
    __asm__("fmin.h %0, %1, %2" : "=f"(r) : "f"(x), "f"(y));
#else
    _Float16 r = x < y ? x : y;
#endif
    return r;
}
N double f_neg_abs(double a) {
    _Float16 x = a;
    _Float16 r = -__builtin_fabsf16(x);
    return r;
}
N int f_less(double a, double b) {
    _Float16 x = a, y = b;
    return x < y;
}
N long f_to_int(double a) {
    _Float16 x = a;
    return (long)x;
}
N double i_to_half(long n) {
    _Float16 x = n;
    return x;
}
N double u_to_half(unsigned n) {
    _Float16 x = n;
    return x;
}

// Zfbfmin: the sixteen-bit format that is the upper half of a single
N double f_bf16(double a) {
#ifdef __riscv
    __bf16 h = (float)a;
    return (float)h;
#else
    // Round to nearest, ties to even, at bit 16.
    float x = (float)a;
    uint32_t u;
    memcpy(&u, &x, 4);
    u += 0x7fff + ((u >> 16) & 1);
    u &= 0xffff0000u;
    memcpy(&x, &u, 4);
    return x;
#endif
}

// Zabha: the atomic operations on a byte and on a halfword. Each returns what was
// there before and what is there after.
N uint64_t a_add8(uint64_t init, uint64_t v) {
    uint8_t cell = init;
    uint8_t old = __atomic_fetch_add(&cell, (uint8_t)v, __ATOMIC_SEQ_CST);
    return ((uint64_t)old << 8) | cell;
}
N uint64_t a_swap16(uint64_t init, uint64_t v) {
    uint16_t cell = init;
    uint16_t old = __atomic_exchange_n(&cell, (uint16_t)v, __ATOMIC_SEQ_CST);
    return ((uint64_t)old << 16) | cell;
}
N uint64_t a_and8(uint64_t init, uint64_t v) {
    uint8_t cell = init;
    uint8_t old = __atomic_fetch_and(&cell, (uint8_t)v, __ATOMIC_SEQ_CST);
    return ((uint64_t)old << 8) | cell;
}
N uint64_t a_or16(uint64_t init, uint64_t v) {
    uint16_t cell = init;
    uint16_t old = __atomic_fetch_or(&cell, (uint16_t)v, __ATOMIC_SEQ_CST);
    return ((uint64_t)old << 16) | cell;
}
N uint64_t a_xor8(uint64_t init, uint64_t v) {
    uint8_t cell = init;
    uint8_t old = __atomic_fetch_xor(&cell, (uint8_t)v, __ATOMIC_SEQ_CST);
    return ((uint64_t)old << 8) | cell;
}
N uint64_t a_max8(uint64_t init, uint64_t v) {
    int8_t cell = init;
    int8_t old = __atomic_fetch_max(&cell, (int8_t)v, __ATOMIC_SEQ_CST);
    return ((uint64_t)(uint8_t)old << 8) | (uint8_t)cell;
}
N uint64_t a_minu16(uint64_t init, uint64_t v) {
    uint16_t cell = init;
    uint16_t old = __atomic_fetch_min(&cell, (uint16_t)v, __ATOMIC_SEQ_CST);
    return ((uint64_t)old << 16) | cell;
}

// Zacas: compare and swap. Each returns whether it swapped, what was found and what
// is there after.
N uint64_t a_cas32(uint64_t init, uint64_t expected, uint64_t desired) {
    uint32_t cell = init, e = expected;
    int ok = __atomic_compare_exchange_n(&cell, &e, (uint32_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return (uint64_t)cell * 1000003 + (uint64_t)e * 7 + ok;
}
N uint64_t a_cas64(uint64_t init, uint64_t expected, uint64_t desired) {
    uint64_t cell = init, e = expected;
    int ok = __atomic_compare_exchange_n(&cell, &e, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return cell * 1000003 + e * 7 + ok;
}
N uint64_t a_cas8(uint64_t init, uint64_t expected, uint64_t desired) {
    uint8_t cell = init, e = expected;
    int ok = __atomic_compare_exchange_n(&cell, &e, (uint8_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return (uint64_t)cell * 1000003 + (uint64_t)e * 7 + ok;
}
N uint64_t a_cas16(uint64_t init, uint64_t expected, uint64_t desired) {
    uint16_t cell = init, e = expected;
    int ok = __atomic_compare_exchange_n(&cell, &e, (uint16_t)desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return (uint64_t)cell * 1000003 + (uint64_t)e * 7 + ok;
}

#ifdef HOST_CHECK
#include <stdio.h>
// name <TAB> arguments <TAB> I or F <TAB> value
#define U(name, ...) printf("%s\t%s\tI\t%llu\n", #name, #__VA_ARGS__, (unsigned long long)name(__VA_ARGS__))
#define D(name, ...) printf("%s\t%s\tF\t%.17g\n", #name, #__VA_ARGS__, (double)name(__VA_ARGS__))
int main(void) {
#include "rva23opt_cases.h"
    return 0;
}
#else
int main(int argc, char **argv) {
    (void)argv;
    return (int)(c_clmul(argc, 3) + a_add8(argc, 1));
}
#endif
