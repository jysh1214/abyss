// Code abyss's own checks must say nothing about: correct code, and code whose
// correctness cannot be seen from where it stands. Each function is the near miss of a
// defect in defects.c. The tests expect no finding in this file.
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define N 10
#define BELOW_ZERO(x) ((x) < 0)
#define FIRST_LIMIT 10
#define SECOND_LIMIT 10
enum color { RED, GREEN, BLUE };
enum level { LOW = 1, LEAST = LOW, HIGH };
struct packet { int len; char data[1]; };
struct named { char name[16]; int id; };
struct node { struct node *next; int value; };
struct buffer { char *data; size_t size; };
int table[N];
int grid[4][8];
extern volatile int port;
void note(const char *s);
void fill(int *out);
void advance(struct node **n);
void *xmalloc(size_t n);
int get(void);

// Indexes that stay inside, or that nothing here says are outside.
int loop_in_bounds(void) { int a[N]; for (int i = 0; i < N; i++) a[i] = i; return a[N - 1]; }
int loop_down(void) { int a[N]; for (int i = N - 1; i >= 0; i--) a[i] = i; return a[0]; }
int loop_unsigned_down(void) { int a[N]; for (unsigned i = N; i-- > 0;) a[i] = 1; return a[0]; }
int loop_sizeof(void) { int a[7]; for (size_t i = 0; i < sizeof a / sizeof a[0]; i++) a[i] = 0; return a[6]; }
int loop_guarded(void) { int a[N]; for (int i = 0; i <= N; i++) { if (i < N) a[i] = i; } return a[0]; }
int loop_guarded_break(void) { int a[N]; for (int i = 0; i <= N; i++) { if (i == N) break; a[i] = i; } return a[0]; }
int loop_guarded_continue(void) { int a[N]; for (int i = 0; i <= N; i++) { if (i >= N) continue; a[i] = i; } return a[0]; }
int loop_previous(void) { int a[N]; a[0] = 0; for (int i = 1; i < N; i++) a[i] = a[i - 1] + 1; return a[9]; }
int loop_changes_counter(void) { int a[N]; for (int i = 0; i <= N; i++) { if (i == 5) i = 0; a[i] = 1; if (a[i]) break; } return 0; }
int loop_bound_changes(int n) { int a[N]; for (int i = 0; i < n; i++) { if (n > N) n = N; a[i] = 0; } return 0; }
int loop_step(void) { int a[N]; for (int i = 0; i < N; i += 3) a[i] = 0; return a[9]; }
int loop_never_runs(void) { int a[N]; for (int i = 20; i < N; i++) a[i] = 0; return 0; }
int loop_sentinel(const int *v) { int a[N] = {0}; int i; for (i = 0; i <= N; i++) { if (v[i] < 0) break; } return i < N ? a[i] : 0; }
int nested(void) { for (int r = 0; r < 4; r++) for (int c = 0; c < 8; c++) grid[r][c] = r * c; return grid[3][7]; }
int while_loop(void) { int a[N]; int i = 0; while (i < N) { a[i] = i; i++; } return a[0]; }
int while_stepped_first(void) { int a[N]; int i = -1; while (i < N - 1) { i++; a[i] = i; } return a[0]; }
int while_continue(void) { int a[N]; int i = 0; while (i <= N) { if (i == N) { i++; continue; } a[i] = i; i++; } return a[0]; }
int while_two_steps(int c) { int a[N]; int i = 0; while (i <= N) { if (c) i++; a[i < N ? i : 0] = i; i++; } return a[0]; }
int while_conditional_step(int c) { int a[N]; int i = 0; while (i < N) { a[i] = 0; if (c) i++; else i += 2; } return a[0]; }
int while_step_varies(void) { int a[N]; int i = 0; int k = 1; while (i <= N) { if (i < N) a[i] = 0; i += k; k = 11; } return a[0]; }
int second_counter(void) { int a[N]; int j = 0; for (int i = 0; i < 5; i++) { a[j] = i; j += 2; } return a[8]; }
int second_conditional(int c) { int a[N]; int j = 0; for (int i = 0; i < 20; i++) { if (c) j++; if (j < N) a[j] = i; } return a[0]; }
int pointer_steps(void) { int a[5]; int *p = a; for (int i = 0; i < 5; i++) { *p = 1; p++; } return a[0]; }
int pointer_steps_inline(void) { char b[8]; char *p = b; for (int i = 0; i < 8; i++) *p++ = 0; return b[0]; }
int pointer_steps_sometimes(int c) { int a[5]; int *p = a; for (int i = 0; i < 9; i++) { if (c) break; *p = 1; if (i < 4) p++; } return a[0]; }
int do_loop(void) { int a[N]; int i = 0; do { a[i] = i; i++; } while (i < N); return a[0]; }
int *one_past(void) { static int a[N]; int *end = &a[N]; return end; }
int pointer_walk(void) { int a[N]; for (int *p = a; p < a + N; p++) *p = 0; return a[0]; }
int checked_index(int i) { int a[N] = {0}; if (i >= 0 && i < N) return a[i]; return -1; }
int checked_early(int i) { int a[N] = {0}; if (i < 0 || i >= N) return -1; return a[i]; }
int clamped(int i) { int a[N] = {0}; if (i >= N) i = N - 1; if (i < 0) i = 0; return a[i]; }
int after_call(void) { int a[N] = {0}; int i = 20; fill(&i); return a[i]; }
int conditional_value(int c) { int a[20] = {0}; int i = 5; if (c) i = 15; return a[i]; }
int ternary(int n) { int a[N] = {0}; int i = n > 5 ? 5 : n < 0 ? 0 : n; return a[i]; }
int with_goto(int n) { int a[N]; int i = 0; again: a[i] = 0; i++; if (i < N && i < n) goto again; return a[0]; }
int with_switch(int k) { int a[N] = {0}; int i = 20; switch (k) { case 1: i = 1; break; case 2: i = 2; break; default: i = 0; } return a[i]; }
int volatile_index(void) { int a[N] = {0}; volatile int i = 20; i = 3; return a[i]; }
int static_index(void) { static int idx = 20; int a[N] = {0}; idx = 2; return a[idx]; }
int table_sum(void) { int sum = 0; for (int i = 0; i < N; i++) sum += table[i]; return sum; }
int trailing(struct packet *p) { return p->data[5]; }
int string_end(void) { const char *s = "abc"; return s[3]; }

// Sizes that fit.
void sized_calls(void) { char buf[16]; memset(buf, 0, sizeof buf); snprintf(buf, sizeof buf, "%d", 5); strncpy(buf, "abc", sizeof buf - 1); note(buf); }
void copy_part(struct named *n) { char tmp[16]; memcpy(tmp, n->name, sizeof n->name); tmp[15] = 0; note(tmp); }
void literal_fits(void) { char b[8]; strcpy(b, "seven77"); note(b); }
void read_some(FILE *f) { char b[64]; if (fgets(b, sizeof b, f)) note(b); if (fread(b, 1, sizeof b, f) > 0) note(b); }
int heap_sized(int n) { int *p = malloc(n * sizeof *p); if (!p) return 0; p[n - 1] = 1; int r = p[0]; free(p); return r; }
int heap_exact(void) { int *p = malloc(10 * sizeof(int)); if (p == NULL) return 0; p[9] = 1; int r = p[9]; free(p); return r; }
int heap_trailing(void) { struct packet *p = malloc(sizeof *p + 32); if (!p) return 0; p->data[20] = 1; int r = p->data[20]; free(p); return r; }

// Allocations that are tested, or whose use is somebody else's.
int heap_assert(void) { char *p = malloc(8); assert(p); p[7] = 0; int r = p[7]; free(p); return r; }
int heap_wrapper(void) { char *p = xmalloc(8); p[0] = 1; int r = p[0]; free(p); return r; }
int heap_tested_in_if(void) { char *p; if ((p = malloc(8)) == NULL) return 0; p[0] = 1; int r = p[0]; free(p); return r; }
int heap_tested_later(int n) { char *p = malloc(8); if (n > 0 && p) { p[0] = 1; n = p[0]; } free(p); return n; }
char *heap_returned(void) { char *p = malloc(8); return p; }
void heap_passed_on(void) { char *p = malloc(8); note(p); free(p); }

// realloc with the old pointer kept.
char *grow(char *p, size_t n) { char *q = realloc(p, n); if (!q) return p; return q; }
char *grow_parameter(char *p, size_t n) { p = realloc(p, n); return p; }
void grow_saved(struct buffer *b, size_t n) { char *old = b->data; char *p = old; p = realloc(p, n); if (!p) { free(old); return; } b->data = p; }

// Arithmetic that fits, and unsigned arithmetic, which wraps by definition.
int unsigned_wraps(void) { unsigned u = 0; u = u - 1; unsigned big = 4000000000u; return (int)(u + big > 5); }
int sums(void) { int a = INT_MAX - 1; int b = a + 1; long c = (long)INT_MAX + 1; return b > 0 && c > 0; }
int shifted(void) { return (1 << 30) | ((1u << 31) != 0); }
int counted_sum(void) { int sum = INT_MAX - 100; for (int i = 0; i < 4; i++) sum += i; return sum; }

// Conversions that keep the value, that somebody wrote, or that are a way of writing.
int seven(void) { return 7; }
int from_function(void) { int a[N]; a[seven()] = 1; return a[0]; }
__attribute__((weak)) int replaceable(void) { return 20; }
int from_weak_function(void) { int a[N] = {0}; return a[replaceable()]; }
char kept_in_char(void) { short wide = 0x7f; char narrow = wide; return narrow; }
char cast_on_purpose(void) { int wide = 0x1234; char low = (char)wide; return low; }
unsigned all_bits(void) { int minus = -1; unsigned all = minus; return all; }
int same_width(void) { unsigned top = 0xfffffffe; unsigned next = top + 1; int as_signed = next; return as_signed; }
unsigned char written_out(void) { unsigned char c = 300 - 45; return c; }
unsigned char masked(int value) { unsigned char low = value & 0xff; return low; }
void bytes_of(unsigned char *out) { unsigned magic = 0xCAFEBABE; out[0] = magic >> 24; out[1] = magic >> 16; out[2] = (magic >> 8) & 0xff; }
char unknown_value(int value) { char c = value; return c; }

// Comparisons with zero that say something.
int macro_compare(unsigned u) { return BELOW_ZERO(u); }
int enum_compare(enum color c) { return c < 0 || c > BLUE; }
int unsigned_above_zero(unsigned u) { return u > 0 && u != 5; }
int signed_compare(int i) { return (i < 0) - (i >= 0); }
int difference_compare(unsigned a, unsigned b) { return (int)(a - b) < 0; }

// scanf with a limit, or with nowhere to overflow.
void scans(void) { char b[8]; int n; if (scanf("%7s %d %*s", b, &n) == 2) note(b); }
void scans_set(FILE *f) { char b[8]; if (fscanf(f, "%7[a-z]%%", b) == 1) note(b); }

// Null tests that come first, or that are about another value of the pointer.
int test_first(struct node *n) { if (!n) return 0; int v = n->value; if (n) return v; return 0; }
int test_in_loop(struct node *n) { int sum = n->value; while (n) { sum += n->value; n = n->next; } return sum; }
int test_for_loop(struct node *n) { int sum = n->value; for (n = n->next; n; n = n->next) sum += n->value; return sum; }
int test_do_loop(struct node *n) { int sum = 0; do { sum += n->value; n = n->next; } while (n); return sum; }
int test_after_assignment(struct node *n) { int v = n->value; n = n->next; if (n) v += n->value; return v; }
int test_address_only(struct named *p) { char *name = p->name; int *id = &p->id; if (!p) return 0; return name[0] + *id; }
int test_conditional_use(struct node *n, int c) { int v = 0; if (c) v = n->value; if (n) v++; return v; }
int test_in_macro(struct node *n) { int v = n->value; assert(n); return v; }
int test_sizeof(struct node *n) { size_t s = sizeof(*n) + sizeof n->value; if (!n) return 0; return (int)s; }
int test_other_pointer(struct node *a, struct node *b) { int v = a->value; if (b) v += b->value; return v; }
int test_compare_pointers(struct node *a, struct node *b) { int v = a->value; if (a == b) return v; return 0; }
int test_address_taken(struct node *n) { int v = n->value; advance(&n); if (n) v += n->value; return v; }
int test_known_object(void) { int x = 1; int *p = &x; *p = 2; if (p) return x; return 0; }
int test_allocation(void) { char *p = malloc(8); if (!p) return 0; p[0] = 1; int r = p[0]; if (p) r++; free(p); return r; }
int test_expect(struct node *n) { if (__builtin_expect(!n, 0)) return 0; int v = n->value; if (n) return v; return 0; }
int test_continue(struct node *n, int k) { int v = 0; for (int i = 0; i < k; i++) { if (i == 1) continue; v += n->value; } if (n) v++; return v; }

// Things that look alike and are not the same.
int chain_distinct(int x) { if (x == 1) return 10; else if (x == 2) return 20; else if (x == 3) return 30; return 0; }
int chain_calls(void) { if (get() == 1) return 1; else if (get() == 1) return 2; return 0; }
int chain_errno(int e) { if (e == EAGAIN) return 1; else if (e == EWOULDBLOCK) return 2; return 0; }
int chain_enumerators(enum level l) { if (l == LOW) return 1; else if (l == LEAST) return 2; return 0; }
int chain_volatile(void) { if (port == 1) return 1; else if (port == 1) return 2; return 0; }
int branches_differ(int x) { int r; if (x > 3) r = 7; else r = 8; return r; }
int branches_macro(int x) { int r; if (x) r = FIRST_LIMIT; else r = SECOND_LIMIT; return r; }
int branches_sizeof(int wide) { size_t n; if (wide) n = sizeof(long); else n = sizeof(long long); return (int)n; }
int branches_empty(int x) { if (x) { } else { } return x; }
int operands_differ(int a, int b) { return (a > 0 && b > 0) || (a > 0 && b < 0); }
int operands_calls(void) { return get() - get(); }
int operands_numbers(void) { return (8 - 8) | (4 & 4); }
int operands_macro(int x) { return x == FIRST_LIMIT || x == SECOND_LIMIT; }
int operands_volatile(void) { return port - port; }
int operands_compared(float f) { return f != f; }

// Conditions that each say something.
int cond_window(int a) { if (0 < a && a < 10) return 1; return 0; }
int cond_outside(int a) { if (a < 0 || a > 10) return 1; return 0; }
int cond_nested(int a) { if (a < 10) { if (a < 5) return 1; } return 0; }
int cond_reassigned(int a) { if (a < 5) { a = get(); if (a < 10) return 1; } return 0; }
int cond_loop(int n) { int sum = 0; while (n > 0) { n = get(); if (n > 0) sum++; } return sum; }
int cond_other_variable(int a, int b) { if (a < 5 && b < 10) return 1; return 0; }
int cond_macro(int a) { if (a < FIRST_LIMIT && a < SECOND_LIMIT + 5) return 1; return 0; }
int cond_sizeof(unsigned long n) { if (n < sizeof(long) && n < 16) return 1; return 0; }
int cond_not_equal(int a) { if (a != 0 && a != 1) return 1; return 0; }
int cond_calls(void) { if (get() > 5 && get() > 10) return 1; return 0; }
int cond_counter(void) { int sum = 0; for (int i = 0; i < 10; i++) { if (i < 5) sum++; } return sum; }
int cond_constant(int a) { const int debug = 0; if (debug && a > 3) return 1; return 0; }
int cond_after_loop(int n) { int i = 0; while (i < n) { if (get()) break; i++; } if (i < n) return 1; return 0; }
