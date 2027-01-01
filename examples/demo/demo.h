#ifndef DEMO_H
#define DEMO_H

#include <stddef.h>
#include <stdint.h>

/* vec.c */
struct vec {
    double *data;
    size_t len;
    size_t cap;
};

void vec_init(struct vec *v, size_t cap);
void vec_push(struct vec *v, double x);
void vec_free(struct vec *v);
double vec_dot(const struct vec *a, const struct vec *b);
double vec_norm(const struct vec *v);
void vec_scale_if_positive(struct vec *v, double k);
long histogram_sum(const int *keys, size_t n, long *buckets, size_t nbuckets);

/* shape.c */
enum shape_kind { SHAPE_CIRCLE, SHAPE_RECT, SHAPE_TRIANGLE, SHAPE_KIND_COUNT };

struct shape {
    char tag;            /* 1 byte, then 7 bytes of padding */
    double a;
    char visible;        /* 1 byte, then 3 bytes of padding */
    enum shape_kind kind;
    double b;
    short id;            /* 2 bytes, then 6 bytes of tail padding */
};

typedef double (*area_fn)(const struct shape *);

double shape_area(const struct shape *s);
const char *shape_name(enum shape_kind kind);
double total_area(const struct shape *shapes, size_t n);

/* util.c */
uint32_t checksum(const unsigned char *buf, size_t n);
int parse_level(const char *text);
int clamp_shift(int value, int amount);
char *copy_label(const char *label, size_t room);
int tree_depth(unsigned n);
int first_negative(const int *xs, size_t n);

#endif
