#!/bin/sh
# Add the riscv64 sanitizer runtimes (compiler-rt) to an existing LLVM installation.
#
# An LLVM install normally carries compiler-rt for its host only, so
# `clang --target=riscv64-unknown-linux-gnu -fsanitize=address` has nothing to link
# against and abyss cannot build the asan@riscv64 / tsan@riscv64 variants. This script
# cross-builds compiler-rt with the install's own clang and copies one new directory into
# it. Nothing that already exists in the install is touched, and clang is not rebuilt.
#
#   tools/riscv64-compiler-rt.sh LLVM_PREFIX LLVM_SOURCE RISCV_PREFIX [DEST]
#
#   LLVM_PREFIX   the install to extend (has bin/clang and bin/llvm-config)
#   LLVM_SOURCE   llvm-project checkout of the same version; it is only read
#   RISCV_PREFIX  RISC-V GNU toolchain prefix with sysroot/ and GCC's runtime
#   DEST          where to put the runtime directory
#                 (default: LLVM_PREFIX/lib/clang/<major>/lib/riscv64-unknown-linux-gnu)
#
# Environment: CMAKE (default: cmake), BUILD_DIR (default: a new temporary directory).
# Needs cmake and ninja. Repeat for every LLVM version abyss is used with.
set -eu

[ $# -ge 3 ] || { sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
prefix=$(cd "$1" && pwd)
source=$(cd "$2" && pwd)
riscv=$(cd "$3" && pwd)
cmake=${CMAKE:-cmake}
triple=riscv64-unknown-linux-gnu
bin=$prefix/bin

[ -x "$bin/clang" ] && [ -x "$bin/llvm-config" ] || { echo "no clang and llvm-config under $bin" >&2; exit 1; }
[ -d "$source/compiler-rt" ] || { echo "$source is not an llvm-project checkout (no compiler-rt/)" >&2; exit 1; }
[ -d "$riscv/sysroot" ] || { echo "$riscv has no sysroot/" >&2; exit 1; }
command -v "$cmake" >/dev/null 2>&1 || { echo "cmake not found (set CMAKE=/path/to/cmake)" >&2; exit 1; }

version=$("$bin/llvm-config" --version)
major=${version%%.*}
dest=${4:-$prefix/lib/clang/$major/lib/$triple}
[ ! -e "$dest" ] || { echo "$dest already exists; remove it first to rebuild" >&2; exit 1; }

tag=$(git -C "$source" describe --tags --always 2>/dev/null || echo unknown)
case $tag in
    *"$version"*) ;;
    *) echo "warning: the source is at '$tag' but the install is LLVM $version; the runtime may not match" >&2 ;;
esac

build=${BUILD_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/compiler-rt-riscv64.XXXXXX")}
stage=$build/stage
mkdir -p "$build"

# LSan and UBSan are always built along with the ones listed.
"$cmake" -G Ninja -S "$source/compiler-rt" -B "$build/obj" \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$stage" \
    -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=riscv64 -DCMAKE_SYSROOT="$riscv/sysroot" \
    -DCMAKE_C_COMPILER="$bin/clang" -DCMAKE_CXX_COMPILER="$bin/clang++" -DCMAKE_ASM_COMPILER="$bin/clang" \
    -DCMAKE_C_COMPILER_TARGET=$triple -DCMAKE_CXX_COMPILER_TARGET=$triple -DCMAKE_ASM_COMPILER_TARGET=$triple \
    -DCMAKE_C_FLAGS="--gcc-toolchain=$riscv" -DCMAKE_CXX_FLAGS="--gcc-toolchain=$riscv" -DCMAKE_ASM_FLAGS="--gcc-toolchain=$riscv" \
    -DCMAKE_AR="$bin/llvm-ar" -DCMAKE_NM="$bin/llvm-nm" -DCMAKE_RANLIB="$bin/llvm-ranlib" -DCMAKE_OBJCOPY="$bin/llvm-objcopy" \
    -DCMAKE_FIND_ROOT_PATH="$riscv/sysroot" -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=NEVER \
    -DLLVM_CMAKE_DIR="$prefix/lib/cmake/llvm" -DLLVM_ENABLE_PER_TARGET_RUNTIME_DIR=ON \
    -DCOMPILER_RT_DEFAULT_TARGET_ONLY=ON -DCOMPILER_RT_INSTALL_PATH="$stage/lib/clang/$major" -DCOMPILER_RT_INCLUDE_TESTS=OFF \
    -DCOMPILER_RT_BUILD_BUILTINS=ON -DCOMPILER_RT_BUILD_SANITIZERS=ON -DCOMPILER_RT_BUILD_PROFILE=ON \
    -DCOMPILER_RT_BUILD_LIBFUZZER=OFF -DCOMPILER_RT_BUILD_XRAY=OFF -DCOMPILER_RT_BUILD_MEMPROF=OFF \
    -DCOMPILER_RT_BUILD_ORC=OFF -DCOMPILER_RT_BUILD_CTX_PROFILE=OFF -DCOMPILER_RT_BUILD_GWP_ASAN=OFF \
    -DCOMPILER_RT_BUILD_PROFILE_ROCM=OFF \
    -DCOMPILER_RT_SANITIZERS_TO_BUILD="asan;tsan;ubsan_minimal" >"$build/configure.log" 2>&1 \
    || { echo "configure failed; see $build/configure.log" >&2; exit 1; }
"$cmake" --build "$build/obj" >"$build/build.log" 2>&1 || { echo "build failed; see $build/build.log" >&2; exit 1; }
"$cmake" --install "$build/obj" >"$build/install.log" 2>&1 || { echo "staging failed; see $build/install.log" >&2; exit 1; }

built=$stage/lib/clang/$major/lib/$triple
[ -f "$built/libclang_rt.asan.a" ] || { echo "the build produced no libclang_rt.asan.a under $built" >&2; exit 1; }
mkdir -p "$(dirname "$dest")"
cp -a "$built" "$dest"

echo "installed $(ls "$dest" | wc -l) files in $dest"
echo "undo with: rm -r $dest"
echo "build directory (safe to delete): $build"
