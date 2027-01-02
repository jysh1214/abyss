// C++ that abyss's own checks must say nothing about; see clean.c.
#include <array>
#include <cstddef>
#include <cstring>
#include <list>
#include <map>
#include <string>
#include <utility>
#include <vector>

void fill(std::vector<int> &v);
int total(const std::vector<int> &v);

// Containers indexed inside their size, or whose size is not known at the index.
int vector_in_bounds() { std::vector<int> v(3); return v[2] + v.at(0); }
int vector_braces() { std::vector<int> one{3}; std::vector<int> three(3); return one[0] + three[2]; }
int vector_loop(const std::vector<int> &v) { int sum = 0; for (std::size_t i = 0; i < v.size(); i++) sum += v[i]; return sum; }
int vector_loop_guarded(const std::vector<int> &v) { int sum = 0; for (std::size_t i = 0; i <= v.size(); i++) { if (i < v.size()) sum += v[i]; } return sum; }
int vector_loop_breaks(const std::vector<int> &v) { int sum = 0; for (std::size_t i = 0; i <= v.size(); i++) { if (i == v.size()) break; sum += v[i]; } return sum; }
int vector_loop_grows(std::vector<int> &v) { int sum = 0; for (std::size_t i = 0; i <= v.size(); i++) { v.push_back(0); sum += v[i]; if (sum > 100) return sum; } return sum; }
int vector_passed() { std::vector<int> v(3); fill(v); return v[5]; }
int vector_read_only() { std::vector<int> v(3); return total(v) + v[2]; }
int vector_resized() { std::vector<int> v(3); v.resize(10); return v[5]; }
int vector_assigned(const std::vector<int> &other) { std::vector<int> v(3); v = other; return v[5]; }
int vector_inserted() { std::vector<int> v(3); v.insert(v.end(), 4, 0); return v[5]; }
int vector_branches(bool big) { std::vector<int> v(3); if (big) v.resize(10); return v[5]; }
int vector_filled_in_loop(int n) { std::vector<int> v; for (int i = 0; i < n; i++) v.push_back(i); return v[2]; }
int vector_by_reference() { std::vector<int> v(3); std::vector<int> &alias = v; alias.resize(10); return v[5]; }
int vector_by_lambda() { std::vector<int> v(3); auto grow = [&v] { v.resize(10); }; grow(); return v[5]; }
int vector_moved() { std::vector<int> v(3); std::vector<int> w = std::move(v); w.resize(8); return w[5]; }
int vector_swapped() { std::vector<int> v(3); std::vector<int> w(10); v.swap(w); return v[5]; }
int vector_from_range(const int *first, const int *last) { std::vector<int> v(first, last); return v[5]; }
int vector_popped() { std::vector<int> v(3); v.pop_back(); v.push_back(1); v.push_back(2); return v[3]; }
int array_in_bounds() { std::array<int, 4> a{}; int sum = 0; for (std::size_t i = 0; i < a.size(); i++) sum += a[i]; return sum + a[3]; }
char string_terminator() { std::string s = "abc"; return s[3]; }
char string_appended() { std::string s = "abc"; s += "def"; return s[5]; }
char string_loop(const std::string &s) { char last = 0; for (std::size_t i = 0; i <= s.size(); i++) last = s[i]; return last; }

// A lambda sees the variables of the function around it, which decides what they hold.
int lambda_captures(int n) { int a[4] = {0}; int i = 7; auto get = [&] { return a[i]; }; i = n & 3; return get(); }
int lambda_changes(int n) { int a[4] = {0}; int i = 7; auto reset = [&i, n] { i = n & 3; }; reset(); return a[i]; }
int lambda_own(int n) { auto get = [](int k) { int a[4] = {0}; int i = k & 3; return a[i]; }; return get(n); }

// Iterators that stay valid, or are not used again.
void erase_properly(std::vector<int> &v) { for (auto it = v.begin(); it != v.end();) { if (*it == 1) it = v.erase(it); else ++it; } }
void erase_and_stop(std::map<int, int> &m, int key) { for (auto it = m.begin(); it != m.end(); ++it) { if (it->first == key) { m.erase(it); break; } } }
void erase_and_return(std::list<int> &l) { for (auto it = l.begin(); it != l.end(); ++it) if (*it == 0) { l.erase(it); return; } }
void erase_post_increment(std::map<int, int> &m) { for (auto it = m.begin(); it != m.end();) { if (it->second == 0) m.erase(it++); else ++it; } }
void erase_by_key(std::map<int, int> &m) { for (auto it = m.begin(); it != m.end(); ++it) if (it->second < 0) { m.erase(0); break; } }
void erase_in_other(std::vector<int> &v, std::vector<int> &w) { for (auto it = v.begin(); it != v.end(); ++it) if (*it == 1 && !w.empty()) w.erase(w.begin()); }
void erase_renewed(std::vector<int> &v) { auto it = v.begin(); v.erase(it); it = v.begin(); if (it != v.end()) *it = 0; }
void erase_last_thing(std::list<int> &l) { auto it = l.begin(); if (it != l.end()) l.erase(it); }
void grow_other(const std::vector<int> &v, std::vector<int> &out) { for (int x : v) out.push_back(x); }
void grow_and_stop(std::vector<int> &v) { for (int x : v) if (x == 1) { v.push_back(2); break; } }
void grow_a_copy(std::vector<int> &v) { for (int x : std::vector<int>(v)) v.push_back(x); }
void grow_afterwards(std::vector<int> &v) { int n = 0; for (int x : v) n += x + (int)v.size(); v.push_back(n); }
void grow_a_list(std::list<int> &l) { for (int x : l) if (x == 1) l.push_back(2); }

// Constructors that give every member a value, or hand the object to what may.
struct Good { int n; int step; Good() : n(0), step(1) {} };
struct InBody { int n; int *p; InBody() { n = 0; p = nullptr; } };
struct ViaFunction { int n; ViaFunction() { init(); } void init() { n = 0; } };
struct ViaMemset { int a; int b; ViaMemset() { std::memset(this, 0, sizeof *this); } };
struct Delegating { int n; Delegating() : Delegating(0) {} Delegating(int v) : n(v) {} };
struct WithDefault { int n = 0; std::string s; WithDefault() {} };
struct ByReference { int n; ByReference() { read(n); } static void read(int &out); };
struct ByAddress { int n; ByAddress() { int *where = &n; *where = 0; } };
struct Copying { int n; Copying() : n(0) {} Copying(const Copying &other) { *this = other; } Copying &operator=(const Copying &) = default; };
struct Holder { std::vector<int> items; std::string name; Holder() {} };
struct WithArray { char text[16]; WithArray() {} };
union Either { int i; float f; Either() {} };
template <typename T> struct Box { T value; int count; Box() : value(), count(0) {} };

// What is defined in a class has to be used for all of it to be compiled.
int use() {
  Good a; InBody b; ViaFunction c; ViaMemset d; Delegating e; WithDefault f; ByReference g; ByAddress h; Copying i; Copying j(i);
  Holder k; WithArray l; Either m; Box<int> n; Box<std::string> o;
  m.i = 1; l.text[0] = 0;
  return a.n + b.n + c.n + d.a + e.n + f.n + g.n + h.n + j.n + (int)k.items.size() + l.text[0] + m.i + n.count + o.count;
}
