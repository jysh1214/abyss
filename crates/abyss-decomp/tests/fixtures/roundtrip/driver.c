#include <stdio.h>
#include <string.h>
struct pt { int x; int y; };
struct node { struct node *next; long val; char tag; };
extern int g_counter; extern long g_table[8];
int arith(int,int,int); long arith64(long,long); unsigned mix32(unsigned,unsigned); int classify(int);
int early_ret(const char*,int); int sum_pts(const struct pt*,int); int sum_pts_vec(const struct pt*,int);
long nested(int,int); int find_first(const int*,int,int); int dense_switch(int,int); int sparse_switch(int);
long list_sum(const struct node*); void set_pt(struct pt*,int,int); long index64(const long*,long);
unsigned fact(unsigned); int fib(int); int many_args(int,int,int,int,int,int); int call_many(int);
int bump(int); int cmp_signed(int,int); int cmp_unsigned(unsigned,unsigned);
int in_range(unsigned long,unsigned long,unsigned long); long widen(int,unsigned); int narrow(long);
double scale(double,double); double avg(const double*,int); int fcmp(double,double); int local_array(int);
size_t my_strlen(const char*); int logic(int,int,int);
#define P(name, fmt, expr) printf("(\"%s\", " fmt "),\n", name, expr)
int main(void) {
    struct pt pts[11]; for (int i = 0; i < 11; i++) { pts[i].x = i * 3 - 4; pts[i].y = 7 - i; }
    int arr[6] = {4, -1, 9, 2, -8, 9};
    long tab[5] = {10, 200, 3000, -40000, 5};
    double dv[4] = {1.0, 2.5, 4.0, -0.5};
    struct node n3 = {0, 100, 1}, n2 = {&n3, 7, 0}, n1 = {&n2, 5, 1};
    P("arith(3,4,5)", "%d", arith(3,4,5)); P("arith(-7,2,9)", "%d", arith(-7,2,9));
    P("arith64(100,37)", "%ld", arith64(100,37)); P("arith64(-5,-9)", "%ld", arith64(-5,-9));
    P("mix32", "%u", mix32(0x1234, 0xff00ff));
    int cl[] = {-5, 0, 5, 50, 500}; for (int i = 0; i < 5; i++) P("classify", "%d", classify(cl[i]));
    P("early_ret(0,1)", "%d", early_ret(0, 1)); P("early_ret(A,0)", "%d", early_ret("A", 0)); P("early_ret(A,3)", "%d", early_ret("A", 3));
    P("sum_pts(0)", "%d", sum_pts(pts, 0)); P("sum_pts(1)", "%d", sum_pts(pts, 1)); P("sum_pts(5)", "%d", sum_pts(pts, 5));
    P("sum_pts_vec(5)", "%d", sum_pts_vec(pts, 5)); P("sum_pts_vec(11)", "%d", sum_pts_vec(pts, 11));
    P("nested(3,4)", "%ld", nested(3,4)); P("nested(0,5)", "%ld", nested(0,5)); P("nested(6,2)", "%ld", nested(6,2));
    P("find_first(9)", "%d", find_first(arr, 6, 9)); P("find_first(2)", "%d", find_first(arr, 6, 2)); P("find_first(77)", "%d", find_first(arr, 6, 77)); P("find_first(n0)", "%d", find_first(arr, 0, 4));
    for (int k = -1; k <= 6; k++) P("dense_switch", "%d", dense_switch(k, 10 + k));
    P("g_counter", "%d", g_counter);
    int sp[] = {1, 100, 10000, -7, 5}; for (int i = 0; i < 5; i++) P("sparse_switch", "%d", sparse_switch(sp[i]));
    P("list_sum", "%ld", list_sum(&n1)); P("list_sum(0)", "%ld", list_sum(0));
    set_pt(&pts[0], 41, -42); P("set_pt.x", "%d", pts[0].x); P("set_pt.y", "%d", pts[0].y);
    P("index64(1)", "%ld", index64(tab, 1)); P("index64(3)", "%ld", index64(tab, 3));
    P("fact(1)", "%u", fact(1)); P("fact(5)", "%u", fact(5)); P("fact(12)", "%u", fact(12));
    P("fib(1)", "%d", fib(1)); P("fib(10)", "%d", fib(10));
    P("many_args", "%d", many_args(1,2,3,4,5,6));
    P("call_many(7)", "%d", call_many(7));
    P("bump(5)", "%d", bump(5)); P("bump(-2)", "%d", bump(-2)); P("g_table3", "%ld", g_table[3]);
    P("cmp_signed(-1,1)", "%d", cmp_signed(-1,1)); P("cmp_signed(1,-1)", "%d", cmp_signed(1,-1));
    P("cmp_unsigned(-1,1)", "%d", cmp_unsigned(0xffffffffu,1)); P("cmp_unsigned(1,-1)", "%d", cmp_unsigned(1,0xffffffffu));
    P("in_range(5)", "%d", in_range(5,1,10)); P("in_range(0)", "%d", in_range(0,1,10)); P("in_range(10)", "%d", in_range(10,1,10));
    P("widen", "%ld", widen(-1, 0xffffffffu)); P("narrow", "%d", narrow(0x100000003L));
    P("scale", "%.17g", scale(2.0, 3.5)); P("avg(3)", "%.17g", avg(dv, 3)); P("avg(4)", "%.17g", avg(dv, 4)); P("avg(0)", "%.17g", avg(dv, 0));
    P("fcmp(1,2)", "%d", fcmp(1,2)); P("fcmp(2,1)", "%d", fcmp(2,1)); P("fcmp(2,2)", "%d", fcmp(2,2));
    P("local_array(3)", "%d", local_array(3)); P("local_array(-1)", "%d", local_array(-1));
    P("my_strlen", "%zu", my_strlen("hello"));
    P("logic(1,1,0)", "%d", logic(1,1,0)); P("logic(-6,0,0)", "%d", logic(-6,0,0)); P("logic(0,0,7)", "%d", logic(0,0,7)); P("logic(0,0,0)", "%d", logic(0,0,0));
    return 0;
}
