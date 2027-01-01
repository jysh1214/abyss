#include "demo.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int run_dot(size_t n, int rounds)
{
    struct vec a, b;
    vec_init(&a, 4);
    vec_init(&b, 4);
    for (size_t i = 0; i < n; i++) {
        vec_push(&a, (double)(i % 17) * 0.5);
        vec_push(&b, (double)(i % 13) - 3.0);
    }
    double acc = 0.0;
    for (int r = 0; r < rounds; r++) {
        acc += vec_dot(&a, &b);
        vec_scale_if_positive(&a, 1.0000001);
    }
    printf("dot: acc=%.3f norm=%.3f\n", acc, vec_norm(&a));
    vec_free(&a);
    vec_free(&b);
    return 0;
}

static int run_hist(size_t n)
{
    int *keys = malloc(n * sizeof(int));
    long buckets[64] = {0};
    for (size_t i = 0; i < n; i++)
        keys[i] = (int)(i * 2654435761u);
    long total = 0;
    for (int r = 0; r < 20; r++)
        total += histogram_sum(keys, n, buckets, 64);
    printf("hist: total=%ld checksum=%u\n", total,
           checksum((const unsigned char *)keys, n * sizeof(int)));
    free(keys);
    return 0;
}

static int run_shapes(void)
{
    struct shape shapes[4] = {
        {'c', 1.5, 1, SHAPE_CIRCLE, 0.0, 1},
        {'r', 2.0, 1, SHAPE_RECT, 3.0, 2},
        {'t', 4.0, 0, SHAPE_TRIANGLE, 5.0, 3},
        {'t', 4.0, 1, SHAPE_TRIANGLE, 5.0, 4},
    };
    for (size_t i = 0; i < 4; i++)
        printf("%-8s %8.3f\n", shape_name(shapes[i].kind), shape_area(&shapes[i]));
    printf("shapes: total=%.3f depth=%d\n", total_area(shapes, 4), tree_depth(1000));
    return 0;
}

static int run_overflow(const char *label)
{
    char *copy = copy_label(label, 8);
    printf("label: %s\n", copy);
    free(copy);
    return 0;
}

static int run_shift(int amount)
{
    printf("shift: %d\n", clamp_shift(3, amount));
    return 0;
}

static int run_crash(void)
{
    int xs[4] = {5, 6, 7, 8};
    int *table = NULL;
    int bad = first_negative(xs, 4);
    printf("crash: reading table[%d]\n", bad);
    return table[bad & 3];
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "dot";
    const char *arg = argc > 2 ? argv[2] : "";

    if (strcmp(mode, "dot") == 0)
        return run_dot(arg[0] ? (size_t)atol(arg) : 200000, 300);
    if (strcmp(mode, "hist") == 0)
        return run_hist(arg[0] ? (size_t)atol(arg) : 2000000);
    if (strcmp(mode, "shapes") == 0)
        return run_shapes();
    if (strcmp(mode, "overflow") == 0)
        return run_overflow(arg[0] ? arg : "a label that is too long");
    if (strcmp(mode, "shift") == 0)
        return run_shift(arg[0] ? atoi(arg) : 40);
    if (strcmp(mode, "level") == 0)
        return parse_level(arg[0] ? arg : "#3");
    if (strcmp(mode, "crash") == 0)
        return run_crash();

    fprintf(stderr, "usage: demo dot|hist|shapes|overflow|shift|level|crash [arg]\n");
    return 2;
}
