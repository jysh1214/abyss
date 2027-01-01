/* Quality set for abyss-decomp: small functions, one idiom each.
 * Built at -O0 and -O2 for x86-64 and RV64GC by build.sh. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct pt { int x; int y; };
struct node { struct node *next; long val; char tag; };

int g_counter;
long g_table[8];
const char *g_name = "abyss";

#define NOINLINE __attribute__((noinline))

NOINLINE int arith(int a, int b, int c) { return (a + b) * c - (a ^ b); }

NOINLINE long arith64(long a, long b) { return a * 3 + (b >> 2) - 7; }

NOINLINE unsigned mix32(unsigned a, unsigned b) { return (a << 5) + (b >> 3) + (a & b); }

NOINLINE int classify(int x)
{
    if (x < 0)
        return -1;
    else if (x == 0)
        return 0;
    else if (x < 10)
        return 1;
    else if (x < 100)
        return 2;
    return 3;
}

NOINLINE int early_ret(const char *s, int n)
{
    if (!s)
        return -1;
    if (n <= 0)
        return -2;
    return s[0] + n;
}

/* Kept as a plain counted loop at -O2 (no vectorizing, no unrolling). */
NOINLINE int sum_pts(const struct pt *p, int n)
{
    int s = 0;
#pragma clang loop vectorize(disable) unroll(disable)
    for (int i = 0; i < n; i++)
        s += p[i].x * p[i].y;
    return s;
}

/* Same source, whatever the optimizer makes of it (SIMD on x86-64). */
NOINLINE int sum_pts_vec(const struct pt *p, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += p[i].x * p[i].y;
    return s;
}

NOINLINE long nested(int n, int m)
{
    long t = 0;
    for (int i = 0; i < n; i++)
        for (int j = 0; j < m; j++)
            t += (long)i * j;
    return t;
}

NOINLINE int find_first(const int *a, int n, int key)
{
    int i = 0;
    while (i < n) {
        if (a[i] < 0) {
            i++;
            continue;
        }
        if (a[i] == key)
            break;
        i++;
    }
    return i;
}

NOINLINE int dense_switch(int k, int v)
{
    switch (k) {
    case 0: puts("zero"); return v + 1;
    case 1: puts("one"); return v * 2;
    case 2: g_counter += v; return v - 3;
    case 3: puts("three"); return v ^ 5;
    case 4: g_counter -= v; return v << 2;
    case 5: puts("five"); return -v;
    default: return 0;
    }
}

NOINLINE int sparse_switch(int k)
{
    switch (k) {
    case 1: return 10;
    case 100: return 20;
    case 10000: return 30;
    case -7: return 40;
    default: return -1;
    }
}

NOINLINE long list_sum(const struct node *n)
{
    long s = 0;
    while (n) {
        if (n->tag)
            s += n->val;
        n = n->next;
    }
    return s;
}

NOINLINE void set_pt(struct pt *p, int x, int y)
{
    p->x = x;
    p->y = y;
}

NOINLINE long index64(const long *a, long i) { return a[i] + a[i + 1]; }

NOINLINE unsigned fact(unsigned n) { return n <= 1 ? 1 : n * fact(n - 1); }

NOINLINE int fib(int n)
{
    if (n < 2)
        return n;
    return fib(n - 1) + fib(n - 2);
}

NOINLINE int many_args(int a, int b, int c, int d, int e, int f) { return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f; }

NOINLINE int call_many(int x)
{
    many_args(x, 1, 2, 3, 4, 5);
    int r = many_args(1, x, 3, x, 5, x);
    printf("r=%d x=%d\n", r, x);
    return r + 1;
}

NOINLINE void hello(const char *who)
{
    printf("hello %s from %s\n", who, g_name);
    puts("done");
}

NOINLINE int bump(int d)
{
    g_counter += d;
    g_table[3] = g_counter;
    return g_counter;
}

NOINLINE int cmp_signed(int a, int b) { return a < b; }
NOINLINE int cmp_unsigned(unsigned a, unsigned b) { return a < b; }
NOINLINE int in_range(unsigned long x, unsigned long lo, unsigned long hi) { return x >= lo && x < hi; }

NOINLINE long widen(int a, unsigned b) { return (long)a + b; }
NOINLINE int narrow(long a) { return (int)a * 2; }

NOINLINE double scale(double x, double k) { return x * k + 1.5; }
NOINLINE double avg(const double *v, int n)
{
    double s = 0.0;
    for (int i = 0; i < n; i++)
        s += v[i];
    return n > 0 ? s / n : 0.0;
}
NOINLINE int fcmp(double a, double b) { return a < b ? -1 : a > b; }

NOINLINE int local_array(int n)
{
    int a[8];
    for (int i = 0; i < 8; i++)
        a[i] = i * n;
    int s = 0;
    for (int i = 0; i < 8; i++)
        s += a[i] & 0xff;
    return s + atoi("12");
}

NOINLINE size_t my_strlen(const char *s)
{
    const char *p = s;
    while (*p)
        p++;
    return (size_t)(p - s);
}

NOINLINE int logic(int a, int b, int c)
{
    if (a > 0 && b > 0)
        return 1;
    if (a < -5 || c == 7)
        return 2;
    return 0;
}

int main(int argc, char **argv)
{
    struct pt pts[3] = {{1, 2}, {3, 4}, {5, 6}};
    struct node n2 = {0, 7, 1}, n1 = {&n2, 5, 0};
    int arr[4] = {4, -1, 9, 2};
    double dv[3] = {1.0, 2.5, 4.0};
    int r = arith(argc, 2, 3) + (int)arith64(argc, 40) + (int)mix32(argc, 9);
    r += classify(argc) + early_ret(argv[0], argc) + sum_pts(pts, 3) + sum_pts_vec(pts, 3);
    r += (int)nested(argc + 2, 3) + find_first(arr, 4, 9);
    r += dense_switch(argc, 3) + sparse_switch(argc * 100);
    r += (int)list_sum(&n1) + (int)index64(g_table, 2) + fact(5) + fib(6);
    set_pt(&pts[0], r, argc);
    r += call_many(argc) + bump(argc) + cmp_signed(argc, 2) + cmp_unsigned(argc, 2);
    r += in_range(argc, 1, 3) + (int)widen(argc, 4) + narrow(argc);
    r += (int)scale(argc, 2.0) + (int)avg(dv, 3) + fcmp(argc, 1.5);
    r += local_array(argc) + (int)my_strlen(argv[0]) + logic(argc, r, 7);
    hello("main");
    printf("%d %d\n", r, pts[0].x);
    return 0;
}
