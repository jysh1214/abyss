// Defects in C++ that abyss's own checks report, one to a function or a class.
//
// A line that ends in "expect: RULE" is where a finding of abyss.RULE belongs; see
// defects.c.
#include <array>
#include <cstddef>
#include <list>
#include <map>
#include <string>
#include <vector>

// An index outside a container whose size is known where it is used.
int vector_constant() { std::vector<int> v(3); return v[3]; } // expect: container-index
int vector_list() { std::vector<int> v = {1, 2, 3}; return v[3]; } // expect: container-index
int vector_filled() { std::vector<int> v(4, 7); return v[4]; } // expect: container-index
int vector_grown() { std::vector<int> v; v.push_back(1); v.push_back(2); return v[2]; } // expect: container-index
int vector_empty() { std::vector<int> v; return v[0]; } // expect: container-index
int vector_cleared() { std::vector<int> v(4); v.clear(); return v[0]; } // expect: container-index
int vector_at() { std::vector<int> v(2); return v.at(2); } // expect: container-index
int vector_counted() { std::vector<int> v(3); int sum = 0; for (int i = 0; i < 4; i++) sum += v[i]; return sum; } // expect: container-index
int vector_loop(const std::vector<int> &v) { int sum = 0; for (std::size_t i = 0; i <= v.size(); i++) sum += v[i]; return sum; } // expect: container-index
int vector_loop_at(const std::vector<int> &v) { int sum = 0; for (std::size_t i = 0; i <= v.size(); ++i) { sum += v.at(i); } return sum; } // expect: container-index
int array_constant() { std::array<int, 4> a{}; return a[4]; } // expect: container-index
int array_loop() { std::array<int, 4> a{}; int sum = 0; for (int i = 0; i <= 4; i++) sum += a[i]; return sum; } // expect: container-index
int array_parameter(const std::array<int, 4> &a) { return a.at(4); } // expect: container-index
char string_constant() { std::string s = "abc"; return s[4]; } // expect: container-index
char string_at() { std::string s = "abc"; return s.at(3); } // expect: container-index

// The same checks inside a lambda, which is a function of its own.
int in_lambda() { auto put = [](int k) { int a[4]; a[4] = k; return a[0]; }; return put(1); } // expect: array-index
int in_lambda_constant() { int a[4] = {0}; const int last = 4; auto get = [&a] { return a[last]; }; return get(); } // expect: array-index

// An iterator used after what made it invalid.
void erase_in_for(std::vector<int> &v) { for (auto it = v.begin(); it != v.end(); ++it) if (*it == 1) v.erase(it); } // expect: iterator-invalid
void erase_then_continue(std::map<int, int> &m) { for (auto it = m.begin(); it != m.end(); ++it) { if (it->second == 0) { m.erase(it); continue; } it->second--; } } // expect: iterator-invalid
void erase_in_while(std::list<int> &l) { auto it = l.begin(); while (it != l.end()) { if (*it == 0) l.erase(it); ++it; } } // expect: iterator-invalid
int erase_then_use(std::list<int> &l) { auto it = l.begin(); l.erase(it); return *it; } // expect: iterator-invalid
void grow_in_range(std::vector<int> &v) { for (int x : v) if (x == 1) v.push_back(2); } // expect: iterator-invalid
void erase_in_range(std::vector<std::string> &names) { for (auto &name : names) { if (name.empty()) names.erase(names.begin()); } } // expect: iterator-invalid

// A constructor that leaves a member without a value.
struct Counter { int n; int step; Counter() : n(0) {} }; // expect: member-uninit
struct Span { const char *start; std::size_t length; bool owned; Span(const char *s) { start = s; } }; // expect: member-uninit
struct Config { int level = 1; double scale; std::string name; Config() {} }; // expect: member-uninit
struct Reader { int fd; int *position; Reader(const Reader &other) : fd(other.fd) {} Reader() : fd(-1), position(nullptr) {} }; // expect: member-uninit

// What is defined in a class has to be used to be compiled.
int use() { Counter c; Span s("x"); Config g; Reader r; Reader copy(r); return c.n + (int)s.length + g.level + copy.fd; }
