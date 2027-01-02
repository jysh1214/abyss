// Defects the asan variant reports beyond AddressSanitizer's own and UBSan's `undefined`
// checks, for tests/e2e.sh: one per argument. Every build of the variant reports the
// first two; the others are reported only by a build that was asked for the check
// (abyss build --check).
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

volatile int zero; // a value the compiler cannot know
static int shared = 3;

// Where the optimizer loses track of a pointer.
__attribute__((noinline)) static char *hide(char *p)
{
    char *volatile q = p;
    return q;
}

// local-bounds: 600 bytes past an array of 8 is inside `big`, beyond the guard
// AddressSanitizer keeps around `small`, so AddressSanitizer has nothing to say.
__attribute__((noinline)) static int far(void)
{
    char small[8];
    char big[4096];
    memset(big, 0, sizeof big);
    memset(small, 0, sizeof small);
    hide(big);
    char *p = small;
    p[600 + zero] = 1;
    return small[0] + big[7];
}

// nullability: the parameter says it is never null.
__attribute__((noinline)) static int length(const char *_Nonnull s)
{
    (void)s;
    return zero;
}

__attribute__((noinline)) static int nonnull(void)
{
    char *volatile none = 0;
    return length(none);
}

// pointer-compare, pointer-subtract: two objects, so neither operation means anything.
__attribute__((noinline)) static int compare(void)
{
    char *volatile a = malloc(8), *volatile b = malloc(8);
    int r = a < b;
    free(a);
    free(b);
    return r;
}

__attribute__((noinline)) static int subtract(void)
{
    char *volatile a = malloc(8), *volatile b = malloc(8);
    int r = (int)(a - b);
    free(a);
    free(b);
    return r != 0;
}

// float-divide-by-zero
__attribute__((noinline)) static int fdiv(void)
{
    volatile double none = 0;
    return 1.0 / none > 1;
}

// unsigned-integer-overflow: the sum wraps around to zero.
__attribute__((noinline)) static int wrap(void)
{
    volatile unsigned most = 4294967295u;
    return (int)(most + 1u);
}

// implicit-conversion: 300 does not fit in eight bits.
__attribute__((noinline)) static int narrow(void)
{
    volatile int wide = 300;
    unsigned char c = wide;
    return c;
}

// auto-var-init: the pointer is never set. As the compiler makes it, the program
// works: the optimizer takes the pointer for the one value it could have been given.
// Filled with the pattern, it is an address where nothing is.
__attribute__((noinline)) static int uninit(void)
{
    int *p;
    if (zero)
        p = &shared;
    return *p;
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    int r;
    if (!strcmp(what, "far"))
        r = far();
    else if (!strcmp(what, "nonnull"))
        r = nonnull();
    else if (!strcmp(what, "compare"))
        r = compare();
    else if (!strcmp(what, "subtract"))
        r = subtract();
    else if (!strcmp(what, "fdiv"))
        r = fdiv();
    else if (!strcmp(what, "wrap"))
        r = wrap();
    else if (!strcmp(what, "narrow"))
        r = narrow();
    else if (!strcmp(what, "uninit"))
        r = uninit();
    else {
        fprintf(stderr, "usage: checks far|nonnull|compare|subtract|fdiv|wrap|narrow|uninit\n");
        return 2;
    }
    printf("%s done %d\n", what, r >= 0);
    return 0;
}
