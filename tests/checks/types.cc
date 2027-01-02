// A C++ object used as a type it is not (the `vptr` check), for tests/e2e.sh. It is
// built three ways: as a C++ program (with WITH_MAIN), as an object that a C program
// links, and as a shared library that a C program loads. The last one must still start:
// the check needs a part of the sanitizer runtime that only a program linked as C++
// has, so code built for a shared library goes without it unless it is asked for.
#include <cstdio>

struct Shape {
    virtual ~Shape() {}
    virtual int sides() const { return 0; }
};

struct Square : Shape {
    int side = 2;
    int sides() const override { return 4; }
};

struct Circle : Shape {
    int radius = 5;
    int area3() const { return 3 * radius * radius; }
};

volatile int which;

__attribute__((noinline)) static Shape *make()
{
    if (which)
        return new Circle;
    return new Square;
}

// A Square taken for a Circle: what is read as the radius is the Square's side.
extern "C" int misuse(void)
{
    Shape *s = make();
    int r = static_cast<Circle *>(s)->area3();
    delete s;
    return r;
}

#ifdef WITH_MAIN
int main()
{
    std::printf("area %d\n", misuse());
    return 0;
}
#endif
