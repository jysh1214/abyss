#include "demo.h"

static double circle_area(const struct shape *s)
{
    return 3.141592653589793 * s->a * s->a;
}

static double rect_area(const struct shape *s)
{
    return s->a * s->b;
}

static double triangle_area(const struct shape *s)
{
    return 0.5 * s->a * s->b;
}

static const area_fn area_table[SHAPE_KIND_COUNT] = {
    circle_area,
    rect_area,
    triangle_area,
};

double shape_area(const struct shape *s)
{
    if (!s->visible)
        return 0.0;
    return area_table[s->kind](s);
}

const char *shape_name(enum shape_kind kind)
{
    switch (kind) {
    case SHAPE_CIRCLE:
        return "circle";
    case SHAPE_RECT:
        return "rect";
    case SHAPE_TRIANGLE:
        return "triangle";
    default:
        return "unknown";
    }
}

double total_area(const struct shape *shapes, size_t n)
{
    double total = 0.0;
    for (size_t i = 0; i < n; i++)
        total += shape_area(&shapes[i]);
    return total;
}
