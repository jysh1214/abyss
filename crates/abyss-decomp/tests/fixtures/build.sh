#!/bin/sh
# Regenerates the test fixtures of abyss-decomp.
#
#   ./build.sh                 the checked-in fixtures (q_{x86,rv}_{O0,O2} + objdump text)
#   ./build.sh corpus <dir>    the big static-libc corpus for tests/corpus.rs and the
#                              whole-.text decoder test (not checked in)
#   ./build.sh roundtrip <dir> compile the printed pseudo-C of every quality.c function
#                              with clang and compare its results with a native build
#   ./build.sh rvv             rvv.objdump: encodings of the RISC-V vector extension as
#                              llvm-objdump prints them (needs only UP)
#
# Needs clang/llvm 23.1.0 and a RISC-V Linux sysroot:
#   UP  the bin directory of the LLVM install (clang, llvm-objdump, ld.lld)
#   R   a RISC-V GNU toolchain prefix (sysroot/, GCC runtime, bin/qemu-riscv64)
# The hand-written debug-info facts in tests/quality.rs were copied from
# `llvm-dwarfdump --debug-info` on these exact binaries: after regenerating with a
# different compiler, re-check them.
set -eu
UP=${UP:?set UP to the bin directory of an LLVM 23.1 install}
HERE=$(cd "$(dirname "$0")" && pwd)

if [ "${1:-}" = rvv ]; then
    # Every encoding rvv.py lists, assembled as raw words and disassembled again; the
    # test compares our text with llvm-objdump's for the selection kept here. To check
    # all of them, compare against the unfiltered list ($WORK/all.objdump).
    WORK=$(mktemp -d)
    python3 "$HERE/rvv.py" words > "$WORK/rvv.s"
    "$UP/llvm-mc" -triple=riscv64 -mattr=+v,+f,+d -filetype=obj "$WORK/rvv.s" -o "$WORK/rvv.o"
    "$UP/llvm-objdump" -d -M no-aliases --mattr=+v,+f,+d "$WORK/rvv.o" |
        sed -n 's/^ *[0-9a-f]*:[ \t]*\([0-9a-f]*\)[ \t]*\(.*\)$/\1\t\2/p' |
        sed -e 's/[ \t]*#.*$//' -e 's/[ \t]*$//' > "$WORK/all.objdump"
    python3 "$HERE/rvv.py" pick < "$WORK/all.objdump" > "$HERE/rvv.objdump"
    echo "$(wc -l < "$HERE/rvv.objdump") of $(wc -l < "$WORK/all.objdump") encodings kept in rvv.objdump; all of them in $WORK/all.objdump"
    exit 0
fi

R=${R:?set R to a RISC-V GNU toolchain prefix}
RV="--target=riscv64-unknown-linux-gnu --sysroot=$R/sysroot --gcc-toolchain=$R"
SRC="$HERE/quality.c"
# Keep the checked-in binaries free of the paths of the machine they were built on.
MAP="-ffile-prefix-map=$HERE=. -ffile-prefix-map=$R=/riscv -ffile-prefix-map=${HOME:-/nonexistent}=/home"

# "addr<TAB>instruction" per line, without symbol annotations and comments.
strip_x86() {
    "$UP/llvm-objdump" -d --no-show-raw-insn -M intel -j .text "$1" |
        sed -n 's/^ *\([0-9a-f]*\):[ \t]*\(.*\)$/\1\t\2/p' |
        sed -e 's/[ \t]*#.*$//' -e 's/ <[^>]*>//g' -e 's/\t\t*/\t/g' -e 's/[ \t]*$//'
}
strip_rv() {
    "$UP/llvm-objdump" -d --no-show-raw-insn -M no-aliases -j .text "$1" |
        sed -n 's/^ *\([0-9a-f]*\):[ \t]*\(.*\)$/\1\t\2/p' |
        sed -e 's/[ \t]*#.*$//' -e 's/ <[^>]*>//g' -e 's/\t\t*/\t/g' -e 's/[ \t]*$//'
}

if [ "${1:-}" = corpus ]; then
    OUT=${2:?usage: build.sh corpus <dir>}
    mkdir -p "$OUT"
    "$UP/clang" -O2 -g -static -fuse-ld=lld "$SRC" -o "$OUT/static_x86"
    # shellcheck disable=SC2086
    "$UP/clang" $RV -O2 -g -static -fuse-ld=lld "$SRC" -o "$OUT/static_rv"
    strip_x86 "$OUT/static_x86" > "$OUT/static_x86.objdump"
    strip_rv "$OUT/static_rv" > "$OUT/static_rv.objdump"
    echo "corpus written to $OUT; run: ABYSS_DECOMP_CORPUS=$OUT cargo test -p abyss-decomp -- --include-ignored --nocapture"
    exit 0
fi

if [ "${1:-}" = roundtrip ]; then
    # Compile the printed pseudo-C and compare its results with a native build.
    WORK=${2:?usage: build.sh roundtrip <work-dir>}
    DEC=${DEC:-$(cd "$HERE/../../../.." && pwd)/target-decomp/debug/examples/dec}
    [ -x "$DEC" ] || { echo "build the example first: cargo build -p abyss-decomp --example dec (DEC=$DEC)"; exit 1; }
    exec python3 "$HERE/roundtrip/roundtrip.py" "$UP/clang" "$DEC" "$HERE" "$WORK"
fi

cd "$HERE"
for O in O0 O2; do
    "$UP/clang" -$O -g -fno-omit-frame-pointer $MAP "$SRC" -o "q_x86_$O"
    # shellcheck disable=SC2086
    "$UP/clang" $RV -$O -g $MAP "$SRC" -o "q_rv_$O"
    strip_x86 "q_x86_$O" > "q_x86_$O.objdump"
    strip_rv "q_rv_$O" > "q_rv_$O.objdump"
done
ls -l q_x86_O0 q_x86_O2 q_rv_O0 q_rv_O2
