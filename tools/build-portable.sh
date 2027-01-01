#!/bin/sh
# Build an abyss binary that can be copied to other machines: statically linked (no
# shared library of the build machine is needed where it runs), and for RISC-V restricted
# to the base instruction set RV64GC, which every Linux-capable RISC-V machine has.
#
#   tools/build-portable.sh                         for this machine's architecture
#   tools/build-portable.sh riscv64 [TOOLCHAIN]     for RISC-V; TOOLCHAIN is a RISC-V GNU
#                                                   toolchain prefix, needed when
#                                                   cross-compiling from another machine
#   tools/build-portable.sh x86_64
#
# Needs the static C library (libc.a; some distributions package it separately) and, for
# a cross build, the Rust target: rustup target add riscv64gc-unknown-linux-gnu
#
# The instruction set is fixed by the target, not by the optimization level: the Rust
# target riscv64gc means RV64GC, and the C code bundled into abyss (SQLite) is compiled
# with -march=rv64gc so that a C compiler with a richer default cannot add to it.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
host=$(uname -m)
arch=${1:-$host}
prefix=${2:-}

case $arch in
    x86_64) target=x86_64-unknown-linux-gnu ;;
    riscv64) target=riscv64gc-unknown-linux-gnu ;;
    *) echo "unknown architecture '$arch' (x86_64, riscv64)" >&2; exit 2 ;;
esac

export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static"
if [ "$arch" = riscv64 ]; then
    export CFLAGS_riscv64gc_unknown_linux_gnu="-march=rv64gc -mabi=lp64d"
    if [ "$host" != riscv64 ]; then
        [ -n "$prefix" ] || { echo "cross-building for riscv64 needs a toolchain prefix: $0 riscv64 /path/to/prefix" >&2; exit 2; }
        gcc=$prefix/bin/riscv64-unknown-linux-gnu-gcc
        [ -x "$gcc" ] || { echo "no $gcc" >&2; exit 1; }
        export CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER="$gcc"
        export CC_riscv64gc_unknown_linux_gnu="$gcc"
        export AR_riscv64gc_unknown_linux_gnu="$prefix/bin/riscv64-unknown-linux-gnu-ar"
    fi
elif [ "$host" != "$arch" ]; then
    echo "cross-building for $arch from $host is not set up" >&2
    exit 2
fi

# An explicit --target keeps the static flag away from build scripts and proc macros,
# which must stay ordinary programs of the build machine.
cargo build --manifest-path "$here/Cargo.toml" --release --locked -p abyss-cli --target "$target"

out=$here/target/$target/release/abyss
if command -v file >/dev/null 2>&1; then
    case $(file -b "$out") in
        *"statically linked"* | *"static-pie linked"*) ;;
        *) echo "warning: $out is not statically linked" >&2 ;;
    esac
fi
echo "$out"
