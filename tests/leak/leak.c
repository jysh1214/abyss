// A program that loses memory, for tests/e2e.sh: run in the asan variant, each leak
// must come back as a finding with the stack that allocated it, and the program's own
// exit status and output must survive the leak check. With the argument `clean` it
// frees everything and there is nothing to report.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *keep;

__attribute__((noinline)) static char *dup_label(const char *s)
{
    char *p = malloc(strlen(s) + 1);
    strcpy(p, s);
    return p;
}

// Three objects from one place: one finding.
__attribute__((noinline)) static void lose(int n, int clean)
{
    for (int i = 0; i < n; i++) {
        char *p = dup_label("lost");
        if (clean)
            free(p);
    }
}

// A block, and a second one that only the first points to.
__attribute__((noinline)) static void **pair(void)
{
    void **outer = malloc(32);
    *outer = malloc(100);
    return outer;
}

// Losing the first block loses the second with it. In a function of its own, so that
// no copy of the pointer is left in main's registers or stack frame, where the leak
// check would find it and count the blocks as still in use.
__attribute__((noinline)) static void lose_pair(int clean)
{
    void **outer = pair();
    if (clean) {
        free(*outer);
        free(outer);
    }
}

int main(int argc, char **argv)
{
    int clean = argc > 1 && strcmp(argv[1], "clean") == 0;
    keep = dup_label("kept"); // still reachable at exit: not a leak
    lose(3, clean);
    lose_pair(clean);
    printf("done %s\n", keep);
    return clean ? 0 : 3;
}
