#!/bin/sh
# Regenerates the test fixtures of abyss-decomp.
#
#   ./build.sh                 the checked-in fixtures (q_{x86,rv}_{O0,O2} + objdump text)
#   ./build.sh rva23           the fixtures built for the RVA23 profile: q_rv_rva23,
#                              b_rv_rva23 (rva23.c), b_rv_rva23opt (rva23opt.c, with the
#                              optional scalar extensions) + objdump text, and
#                              rva23.expect, rva23opt.expect
#   ./build.sh corpus <dir>    the big static-libc corpus for tests/corpus.rs and the
#                              whole-.text decoder test (not checked in)
#   ./build.sh roundtrip <dir> compile the printed pseudo-C of every quality.c function
#                              with clang and compare its results with a native build
#   ./build.sh rvv             rvv.objdump: encodings of the RISC-V vector extension and
#                              of vector cryptography as llvm-objdump prints them
#                              (needs only UP)
#   ./build.sh rvx             rvx.objdump: the same for all other RISC-V instructions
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

if [ "${1:-}" = rvv ] || [ "${1:-}" = rvx ]; then
    # Every encoding rvv.py (the vector extension and vector cryptography) or rvx.py
    # (everything else) lists, assembled as raw words and disassembled again with all
    # that the RVA23 profiles name switched on: what a kernel must have (rva23s64,
    # which includes what a program must have) and what either may have. The test
    # compares our text with llvm-objdump's for the selection kept here. To check all
    # of them, compare against the unfiltered list ($WORK/all.objdump; "address, word,
    # text" on each line).
    RVATTR=+rva23s64,+zvkng,+zvksg,+zvbc,+zabha,+zacas,+zfh,+zvfh,+zbc,+zfbfmin,+zvfbfmin,+zvfbfwma
    RVATTR=$RVATTR,+experimental-zicfilp,+experimental-zicfiss
    WORK=$(mktemp -d)
    python3 "$HERE/$1.py" words > "$WORK/words.s"
    "$UP/llvm-mc" -triple=riscv64 -mattr=$RVATTR -filetype=obj "$WORK/words.s" -o "$WORK/words.o"
    "$UP/llvm-objdump" -d -M no-aliases --mattr=$RVATTR "$WORK/words.o" |
        sed -n 's/^ *\([0-9a-f]*\):[ \t]*\([0-9a-f]*\)[ \t]*\(.*\)$/\1\t\2\t\3/p' |
        sed -e 's/[ \t]*#.*$//' -e 's/ <[^>]*>//g' -e 's/[ \t]*$//' > "$WORK/all.objdump"
    if [ "$1" = rvv ]; then
        cut -f2- "$WORK/all.objdump" | python3 "$HERE/rvv.py" pick > "$HERE/rvv.objdump"
    else
        python3 "$HERE/rvx.py" pick < "$WORK/all.objdump" > "$HERE/rvx.objdump"
    fi
    echo "$(wc -l < "$HERE/$1.objdump") of $(wc -l < "$WORK/all.objdump") encodings kept in $1.objdump; all of them in $WORK/all.objdump"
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
if [ "${1:-}" = rva23 ]; then
    # The RVA23 profile: quality.c again, and one function for each kind of instruction
    # the profile adds (rva23.c) or leaves optional (rva23opt.c, built with those
    # extensions on). The host builds of the two print what their functions return for
    # the cases in rva23_cases.h and rva23opt_cases.h.
    # shellcheck disable=SC2086
    "$UP/clang" $RV -O2 -g -march=rva23u64 $MAP "$SRC" -o q_rv_rva23
    # shellcheck disable=SC2086
    "$UP/clang" $RV -O2 -g -march=rva23u64 $MAP rva23.c -lm -o b_rv_rva23
    # shellcheck disable=SC2086
    "$UP/clang" $RV -O2 -g -march=rva23u64_zbc_zfh_zfbfmin_zabha_zacas $MAP rva23opt.c -lm -o b_rv_rva23opt
    strip_rv q_rv_rva23 > q_rv_rva23.objdump
    strip_rv b_rv_rva23 > b_rv_rva23.objdump
    strip_rv b_rv_rva23opt > b_rv_rva23opt.objdump
    HOSTCHECK=$(mktemp)
    for f in rva23 rva23opt; do
        "$UP/clang" -O2 -DHOST_CHECK $f.c -lm -o "$HOSTCHECK"
        "$HOSTCHECK" > $f.expect
    done
    rm -f "$HOSTCHECK"
    ls -l q_rv_rva23 b_rv_rva23 b_rv_rva23opt rva23.expect rva23opt.expect
    exit 0
fi
for O in O0 O2; do
    "$UP/clang" -$O -g -fno-omit-frame-pointer $MAP "$SRC" -o "q_x86_$O"
    # shellcheck disable=SC2086
    "$UP/clang" $RV -$O -g $MAP "$SRC" -o "q_rv_$O"
    strip_x86 "q_x86_$O" > "q_x86_$O.objdump"
    strip_rv "q_rv_$O" > "q_rv_$O.objdump"
done
ls -l q_x86_O0 q_x86_O2 q_rv_O0 q_rv_O2
