#include "demo.h"

#include <math.h>
#include <stdlib.h>

void vec_init(struct vec *v, size_t cap)
{
    v->data = malloc(cap * sizeof(double));
    v->len = 0;
    v->cap = cap;
}

void vec_push(struct vec *v, double x)
{
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->data = realloc(v->data, v->cap * sizeof(double));
    }
    v->data[v->len++] = x;
}

void vec_free(struct vec *v)
{
    free(v->data);
    v->data = NULL;
    v->len = v->cap = 0;
}

/* The hot loop of the "dot" workload. */
double vec_dot(const struct vec *a, const struct vec *b)
{
    double sum = 0.0;
    size_t n = a->len < b->len ? a->len : b->len;
    for (size_t i = 0; i < n; i++)
        sum += a->data[i] * b->data[i];
    return sum;
}

double vec_norm(const struct vec *v)
{
    return sqrt(vec_dot(v, v));
}

/* The early exit keeps the loop from being vectorized. */
void vec_scale_if_positive(struct vec *v, double k)
{
    for (size_t i = 0; i < v->len; i++) {
        if (v->data[i] < 0.0)
            break;
        v->data[i] *= k;
    }
}

/* Indirect, data-dependent stores: another loop the vectorizer gives up on. */
long histogram_sum(const int *keys, size_t n, long *buckets, size_t nbuckets)
{
    long total = 0;
    for (size_t i = 0; i < n; i++) {
        size_t slot = (size_t)(unsigned)keys[i] % nbuckets;
        buckets[slot] += keys[i];
        total += buckets[slot];
    }
    return total;
}
