// Vector code written with the intrinsics of <riscv_vector.h>, and half precision:
// what tests/e2e.sh builds for the RVA23 profile and decompiles with its debug
// information. Each function is one thing the decompiler has to get right: vectors
// as arguments and results, a vector kept in the frame across a call, the rounding
// mode of the fixed-point instructions, a float type of sixteen bits.
#include <riscv_vector.h>
#include <stdint.h>
#include <stdio.h>

#define NI __attribute__((noinline))

static volatile int calls;

// A call the compiler knows nothing about: vectors do not survive it in registers.
NI void note(void) { calls = calls + 1; }

NI vint32m1_t vadd3(vint32m1_t a, vint32m1_t b, vint32m1_t c, size_t vl) {
    return __riscv_vadd_vv_i32m1(__riscv_vadd_vv_i32m1(a, b, vl), c, vl);
}

NI vint32m1_t keep_across_call(vint32m1_t a, vint32m1_t b, size_t vl) {
    vint32m1_t t = __riscv_vadd_vv_i32m1(a, b, vl);
    note();
    return __riscv_vmul_vv_i32m1(t, a, vl);
}

NI vint32m1_t vlib_add(vint32m1_t a, vint32m1_t b, size_t vl) { return __riscv_vadd_vv_i32m1(a, b, vl); }

NI void user(int32_t *d, const int32_t *x, const int32_t *y, size_t n) {
    while (n) {
        size_t vl = __riscv_vsetvl_e32m1(n);
        vint32m1_t r = vlib_add(__riscv_vle32_v_i32m1(x, vl), __riscv_vle32_v_i32m1(y, vl), vl);
        __riscv_vse32_v_i32m1(d, r, vl);
        d += vl;
        x += vl;
        y += vl;
        n -= vl;
    }
}

// The same averaging addition rounded up and rounded down.
NI void two_modes(uint8_t *d, const uint8_t *a, const uint8_t *b, size_t n) {
    while (n) {
        size_t vl = __riscv_vsetvl_e8m1(n);
        vuint8m1_t va = __riscv_vle8_v_u8m1(a, vl), vb = __riscv_vle8_v_u8m1(b, vl);
        vuint8m1_t up = __riscv_vaaddu_vv_u8m1(va, vb, __RISCV_VXRM_RNU, vl);
        vuint8m1_t dn = __riscv_vaaddu_vv_u8m1(va, vb, __RISCV_VXRM_RDN, vl);
        __riscv_vse8_v_u8m1(d, __riscv_vsub_vv_u8m1(up, dn, vl), vl);
        d += vl;
        a += vl;
        b += vl;
        n -= vl;
    }
}

NI _Float16 half_add(_Float16 a, _Float16 b) { return a + b; }

int main(void) {
    int32_t x[19], y[19], z[19];
    uint8_t p[19], q[19], r[19];
    for (int i = 0; i < 19; i++) {
        x[i] = i;
        y[i] = 100 - i;
        p[i] = (uint8_t)(3 * i);
        q[i] = (uint8_t)(i + 1);
    }
    user(z, x, y, 19);
    two_modes(r, p, q, 19);
    size_t vl = __riscv_vsetvl_e32m1(4);
    vint32m1_t a = __riscv_vle32_v_i32m1(x, vl), b = __riscv_vle32_v_i32m1(y, vl);
    int32_t k[4];
    __riscv_vse32_v_i32m1(k, keep_across_call(vadd3(a, b, a, vl), b, vl), vl);
    long sum = 0;
    for (int i = 0; i < 19; i++)
        sum += z[i] + r[i];
    for (size_t i = 0; i < vl; i++)
        sum += k[i];
    _Float16 h = half_add((_Float16)1.5, (_Float16)2.25);
    printf("sum=%ld half=%g calls=%d\n", sum, (double)h, calls);
    return 0;
}
