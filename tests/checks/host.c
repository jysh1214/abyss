// The C program around types.cc, for tests/e2e.sh: it links the C++ object, or loads
// the shared library made from it.
#include <stdio.h>

int misuse(void);

int main(void)
{
    printf("area %d\n", misuse());
    return 0;
}
