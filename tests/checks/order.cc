// A global object used before it is initialised, for tests/e2e.sh. This file comes
// first on the link line, so its initialiser runs first and reads `late`, which late.cc
// has not computed yet: the program prints 0 where the source says 42.
#include <cstdio>

extern int late;

__attribute__((noinline)) static int peek()
{
    return late;
}

int early = peek();

int main()
{
    std::printf("early %d\n", early);
    return 0;
}
