#include "demo.h"

#include <stdlib.h>
#include <string.h>

uint32_t checksum(const unsigned char *buf, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= buf[i];
        h *= 16777619u;
    }
    return h;
}

/* Defect (static analysis): `end` is dereferenced on a path where it is still NULL. */
int parse_level(const char *text)
{
    char *end = NULL;
    long value = 0;
    if (text[0] != '#')
        value = strtol(text, &end, 10);
    if (*end != '\0')
        return -1;
    return (int)value;
}

/* Defect (UBSan): shifting by `amount` >= 32, and signed overflow for large values. */
int clamp_shift(int value, int amount)
{
    int shifted = value << amount;
    return shifted + 2147483600;
}

/* Defect (ASan): copies strlen(label) + 1 bytes into `room` bytes. */
char *copy_label(const char *label, size_t room)
{
    char *out = malloc(room);
    strcpy(out, label);
    return out;
}

int tree_depth(unsigned n)
{
    if (n < 2)
        return 1;
    int left = tree_depth(n / 2);
    int right = tree_depth(n - n / 2 - 1);
    return 1 + (left > right ? left : right);
}

/* Defect (crash): returns xs[n] when nothing is negative; callers index with it. */
int first_negative(const int *xs, size_t n)
{
    size_t i = 0;
    while (i < n && xs[i] >= 0)
        i++;
    return xs[i];
}
