#!/usr/bin/env python3
"""Round-trip check of the printed pseudo-C (opt-in, needs clang; see ../build.sh).

For each fixture: decompile every function of quality.c with the `dec` example (no
debug info), compile the printed text as C together with driver.c, run it, and compare
every result with a native build of quality.c. This exercises the printer (casts,
precedence, statement forms) on top of what the in-crate interpreter test covers.

usage: roundtrip.py <clang> <dec-example-binary> <fixtures-dir> <work-dir>
"""
import collections
import os
import re
import subprocess
import sys

clang, dec, fixtures, work = sys.argv[1:5]
here = os.path.dirname(os.path.abspath(__file__))
FUNCS = """arith arith64 mix32 classify early_ret sum_pts sum_pts_vec nested find_first
dense_switch sparse_switch list_sum set_pt index64 fact fib many_args call_many hello bump
cmp_signed cmp_unsigned in_range widen narrow scale avg fcmp local_array my_strlen logic""".split()
WIDE = ("arith64", "nested", "list_sum", "index64", "widen", "my_strlen", "g_table3")
NOISE = re.compile(r"^(zero|one|three|five|r=|hello|done)")


def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def results(text):
    out = collections.defaultdict(list)
    order = []
    for line in text.splitlines():
        m = re.match(r'\("([^"]*)", (.*)\),', line)
        if m and not NOISE.match(line):
            out[m.group(1)].append(m.group(2))
            order.append((m.group(1), m.group(2)))
    return out, order


def norm(value, label):
    x = float(value)
    if label.startswith(("scale", "avg")):
        return x
    x = int(x)
    if label.split("(")[0] in WIDE:
        return x
    return (x + 2**31) % 2**32 - 2**31


os.makedirs(work, exist_ok=True)
driver = open(os.path.join(here, "driver.c")).read()
# Native reference.
subprocess.run([clang, "-O1", "-w", "-Dmain=quality_main", "-c", os.path.join(fixtures, "quality.c"), "-o", os.path.join(work, "q.o")], check=True)
subprocess.run([clang, "-O1", "-w", os.path.join(work, "q.o"), os.path.join(here, "driver.c"), "-o", os.path.join(work, "native")], check=True)
want, _ = results(run([os.path.join(work, "native")]))

total = bad = 0
for fx in ["q_x86_O0", "q_x86_O2", "q_rv_O0", "q_rv_O2"]:
    head = [
        "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\n#include <stdbool.h>\n",
        "static unsigned long __mulhu(unsigned long a, unsigned long b) { return ((unsigned __int128)a * b) >> 64; }\n",
        'int g_counter; long g_table[8]; const char *g_name = "abyss";\n',
    ]
    bodies, skipped = [], []
    for fn in FUNCS:
        text = run([dec, os.path.join(fixtures, fx), fn])
        if "__m128" in text or "goto *" in text or "__asm" in text:
            skipped.append(fn)  # SIMD: not C
            continue
        head.append(text.split("\n")[0] + ";\n")
        bodies.append(re.sub(r"\[\];", "[64];", text) + "\n")
    main = driver[driver.index("int main(void) {"):]
    main = re.sub(r"sum_pts(_vec)?\(pts", r"sum_pts\1((long)pts", main)
    for a, b in [("find_first(arr", "find_first((long)arr"), ("list_sum(&n1)", "list_sum((long)&n1)"),
                 ("set_pt(&pts[0]", "set_pt((long)&pts[0]"), ("index64(tab", "index64((long)tab"),
                 ("avg(dv", "avg((long)dv"), ('early_ret("A"', 'early_ret((long)"A"'),
                 ('my_strlen("hello")', 'my_strlen((long)"hello")')]:
        main = main.replace(a, b)
    for fn in skipped:
        main = re.sub(r'P\("[^"]*", "[^"]*", %s\([^;]*\)\);' % fn, "", main)
    main = main.replace('"%d"', '"%ld"').replace('"%u"', '"%ld"').replace('"%zu"', '"%ld"')
    main = re.sub(r'P\(("[^"]*"), "%ld", ', r'P(\1, "%ld", (long)(int)', main)
    for name in WIDE:
        main = re.sub(r'P\(("%s[^"]*"), "%%ld", \(long\)\(int\)' % name, r'P(\1, "%ld", (long)', main)
    src = os.path.join(work, fx + ".c")
    with open(src, "w") as f:
        f.write("".join(head) + "".join(bodies))
        f.write("struct pt { int x; int y; };\nstruct node { struct node *next; long val; char tag; };\n")
        f.write('#define P(name, fmt, expr) printf("(\\"%s\\", " fmt "),\\n", name, expr)\n')
        f.write(main)
    exe = os.path.join(work, fx)
    subprocess.run([clang, "-O0", "-w", "-Wno-error=int-conversion", "-Wno-error=incompatible-pointer-types", src, "-lm", "-o", exe], check=True)
    _, got = results(run([exe]))
    queue = {k: list(v) for k, v in want.items()}
    n = wrong = 0
    for label, value in got:
        expect = queue[label].pop(0) if queue.get(label) else None
        n += 1
        if expect is None or norm(value, label) != norm(expect, label):
            wrong += 1
            print(f"  MISMATCH {fx} {label}: got {value}, want {expect}")
    print(f"{fx}: {n} results, {wrong} mismatches, skipped (SIMD) {skipped}")
    total += n
    bad += wrong
print(f"round trip: {total} results, {bad} mismatches")
sys.exit(1 if bad else 0)
