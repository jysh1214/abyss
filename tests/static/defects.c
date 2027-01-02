// Defects that abyss's own checks report, one to a function.
//
// A line that ends in "expect: RULE" is where a finding of abyss.RULE belongs. The
// tests compare both ways: every such line has its finding, and there is no finding
// anywhere else in this file.
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum color { RED, GREEN, BLUE };
struct buffer { char *data; size_t size; };
struct named { char name[16]; int id; };
struct node { struct node *next; int value; };
int table[10];
int grid[4][8];
char *shared;
void note(const char *s);
int get_more(void);

// An index outside an array whose size its type gives.
int index_constant(void) { int a[10]; a[10] = 1; return a[0]; } // expect: array-index
int index_negative(void) { int a[10] = {0}; int i = -1; return a[i]; } // expect: array-index
int index_loop(void) { int a[10]; for (int i = 0; i <= 10; i++) a[i] = i; return a[3]; } // expect: array-index
int index_loop_down(void) { int a[10]; for (int i = 10; i >= 0; i--) a[i] = 0; return a[0]; } // expect: array-index
int index_loop_step(void) { int a[10]; for (int i = 0; i < 12; i += 2) a[i] = 0; return a[0]; } // expect: array-index
int index_global(void) { return table[10]; } // expect: array-index
int index_row(void) { return grid[4][0]; } // expect: array-index
int index_column(void) { int sum = 0; for (int r = 0; r < 4; r++) for (int c = 0; c <= 8; c++) sum += grid[r][c]; return sum; } // expect: array-index
int index_member(struct named *n) { return n->name[16]; } // expect: array-index
int index_after_test(int i) { int a[10] = {0}; if (i >= 10) return a[i]; return 0; } // expect: array-index
int index_enum(void) { int by_color[BLUE]; by_color[BLUE] = 1; return by_color[0]; } // expect: array-index
int index_offset(void) { int a[10]; for (int i = 0; i < 10; i++) a[i + 1] = i; return a[1]; } // expect: array-index
int index_sizeof(void) { char b[8]; b[sizeof b] = 0; return b[0]; } // expect: array-index
int index_while(void) { int a[10]; int i = 0; while (i <= 10) { a[i] = i; i++; } return a[0]; } // expect: array-index
int index_while_down(void) { int i = 4; while (i >= -1) { table[i] = 1; i--; } return table[0]; } // expect: array-index
int index_second_counter(void) { int a[10]; int j = 0; for (int i = 0; i < 6; i++) { a[j] = i; j += 2; } return a[0]; } // expect: array-index
int index_header_pair(void) { int a[10]; int i, j; for (i = 0, j = 5; i < 6; i++, j++) a[j] = i; return a[5]; } // expect: array-index
int five(void) { return 5; }
int index_from_function(void) { int a[5]; a[five()] = 1; return a[0]; } // expect: array-index

// More bytes than a buffer has.
void size_strcpy(void) { char b[8]; strcpy(b, "this string is too long"); note(b); } // expect: buffer-size
void size_memset(void) { char b[8]; memset(b, 0, 16); note(b); } // expect: buffer-size
void size_memcpy(const char *from) { char b[8]; memcpy(b, from, sizeof(struct named)); note(b); } // expect: buffer-size
void size_snprintf(int n) { char b[8]; snprintf(b, 16, "%d", n); note(b); } // expect: buffer-size
void size_fgets(FILE *f) { char b[8]; if (fgets(b, 64, f)) note(b); } // expect: buffer-size
void size_fread(FILE *f) { char b[8]; if (fread(b, 1, 64, f) > 0) note(b); } // expect: buffer-size
void size_member(struct named *n) { memset(n->name, 0, 32); } // expect: buffer-size
int size_heap(void) { int *p = malloc(10); if (!p) return 0; p[5] = 1; int r = p[5]; free(p); return r; } // expect: buffer-size
int size_heap_loop(void) { char *p = malloc(16); if (!p) return 0; for (int i = 0; i <= 16; i++) p[i] = 0; int r = p[0]; free(p); return r; } // expect: buffer-size
int size_calloc(void) { int *p = calloc(4, sizeof(int)); if (!p) return 0; p[4] = 1; int r = p[0]; free(p); return r; } // expect: buffer-size
int size_pointer(void) { char b[8]; char *p = b; p += 8; *p = 0; return b[0]; } // expect: buffer-size
int size_walk(void) { int a[5]; int *p = a; for (int i = 0; i <= 5; i++) { *p = 1; p++; } return a[0]; } // expect: buffer-size
int size_walk_inline(void) { char b[8]; char *p = b; for (int i = 0; i < 9; i++) *p++ = 0; return b[0]; } // expect: buffer-size
int size_walk_back(void) { int a[5]; int *p = &a[4]; for (int i = 0; i <= 5; i++) { *p = 1; p--; } return a[0]; } // expect: buffer-size

// Arithmetic on values the code gives, with a result its type cannot hold.
int overflow_add(void) { int most = INT_MAX; return most + 1; } // expect: int-overflow
int overflow_multiply(void) { int big = 100000; return big * big; } // expect: int-overflow
int overflow_negate(void) { int least = INT_MIN; return -least; } // expect: int-overflow
int overflow_increment(void) { int most = INT_MAX; most++; return most; } // expect: int-overflow
long overflow_before_widening(void) { int million = 1000000; long total = million * 3000; return total; } // expect: int-overflow

// A value the program computed, converted where nobody asked to a type too small for it.
char lost_in_char(void) { short wide = 0x80; char narrow = wide; return narrow; } // expect: conversion-loss
char lost_after_sum(void) { char most = 0x7f; char next = most + 1; return next; } // expect: conversion-loss
unsigned char lost_high_bits(void) { unsigned short wide = 0x0100; unsigned char narrow = wide; return narrow; } // expect: conversion-loss
short lost_in_short(void) { int big = 70000; short small = big; return small; } // expect: conversion-loss
int lost_from_long(void) { unsigned long wide = 0xffffffff; int narrow = wide; return narrow; } // expect: conversion-loss

// Memory used as it came from an allocation that can fail.
void unchecked_index(void) { char *p = malloc(8); p[0] = 1; note(p); free(p); } // expect: alloc-unchecked
int unchecked_deref(void) { int *p = malloc(sizeof *p); *p = 1; int r = *p; free(p); return r; } // expect: alloc-unchecked
void unchecked_member(void) { struct node *n = malloc(sizeof *n); n->next = 0; n->value = 1; free(n); } // expect: alloc-unchecked
void unchecked_memset(size_t n) { char *p = malloc(n); memset(p, 0, n); free(p); } // expect: alloc-unchecked
void unchecked_calloc(void) { int *p = calloc(4, sizeof *p); p[1] = 2; free(p); } // expect: alloc-unchecked
char *unchecked_strdup(const char *s) { char *copy = strdup(s); copy[0] = 'x'; return copy; } // expect: alloc-unchecked
void unchecked_realloc(struct buffer *b) { char *bigger = realloc(b->data, b->size * 2); bigger[b->size] = 0; b->data = bigger; } // expect: alloc-unchecked

// The one pointer to a block overwritten with what realloc returns.
void lost_member(struct buffer *b, size_t n) { b->data = realloc(b->data, n); b->size = n; } // expect: realloc-lost
void lost_global(size_t n) { shared = realloc(shared, n); } // expect: realloc-lost
void lost_local(size_t n) { char *p = malloc(16); if (!p) return; p = realloc(p, n); if (p) note(p); free(p); } // expect: realloc-lost

// A comparison that can only go one way.
int unsigned_below_zero(unsigned u) { if (u < 0) return 1; return 0; } // expect: unsigned-compare
int unsigned_at_least_zero(size_t n) { return n >= 0; } // expect: unsigned-compare
int unsigned_member(struct buffer *b) { return b->size < 0; } // expect: unsigned-compare
int unsigned_flipped(unsigned u) { return 0 > u; } // expect: unsigned-compare

// Input read into a buffer with nothing to stop it at the buffer's end.
void scan_string(void) { char b[8]; if (scanf("%s", b) == 1) note(b); } // expect: scanf-width
void scan_set(FILE *f) { char b[8]; int n; if (fscanf(f, "%d %[a-z]", &n, b) == 2) note(b); } // expect: scanf-width
void scan_from_string(const char *line) { char word[8]; if (sscanf(line, "%s", word) == 1) note(word); } // expect: scanf-width

// A pointer tested for null after memory was reached through it.
int late_test(struct node *n) { int v = n->value; if (n == NULL) return 0; return v; } // expect: null-test-after-use
int late_test_not(int *p) { int v = *p; if (!p) return -1; return v; } // expect: null-test-after-use
int late_test_in_condition(struct node *n) { if (n->value > 0 && n) return 1; return 0; } // expect: null-test-after-use
int late_test_index(const char *s) { char first = s[0]; if (s) return first; return 0; } // expect: null-test-after-use
int late_test_ternary(struct node *n) { int v = n->value; return n ? v : 0; } // expect: null-test-after-use

// The same thing written twice where two different things were meant.
int twice_condition(int x) { if (x == 1) return 10; else if (x == 2) return 20; else if (x == 1) return 30; return 0; } // expect: duplicate-condition
int twice_branch(int x) { int r; if (x > 3) r = 7; else r = 7; return r; } // expect: duplicate-branch
int twice_operand(int a, int b) { return (a > 0 && b > 0) || (a > 0 && b > 0); } // expect: same-operands
int twice_in_chain(int a, int b) { return a == 1 || b == 2 || a == 1; } // expect: same-operands
int twice_subtracted(struct buffer *b) { return (int)(b->size - b->size); } // expect: same-operands
int twice_enumerator(void) { return RED | GREEN | RED; } // expect: same-operands

// A condition that the conditions around it have already settled.
int known_contradiction(int a) { if (a == 0 && a == 1) return 1; return 0; } // expect: condition-known
int known_ranges_apart(int a) { if (a < 5 && 10 < a) return 1; return 0; } // expect: condition-known
int known_redundant(int a) { if (5 < a && 10 < a) return 1; return 0; } // expect: condition-known
int known_redundant_pair(int a) { if ((0 < a && a < 10) && (2 < a && a < 8)) return 1; return 0; } // expect: condition-known
int known_either(int a) { if (5 < a || 10 < a) return 1; return 0; } // expect: condition-known
int known_always(int a) { if (a != 0 || a != 1) return 1; return 0; } // expect: condition-known
int known_nested(int a) { if (a < 5) { if (a < 10) return 1; } return 0; } // expect: condition-known
int known_nested_never(int a) { if (a < 5) { if (10 < a) return 1; } return 0; } // expect: condition-known
int known_after_return(int n) { if (n <= 0) return 0; if (n < 1) return 1; return 2; } // expect: condition-known
int known_in_loop(int n) { int sum = 0; while (n > 0) { if (n > 0) sum++; sum += get_more(); } return sum; } // expect: condition-known
