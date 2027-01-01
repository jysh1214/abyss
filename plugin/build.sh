#!/bin/sh
# Build the abyss plugin for one LLVM installation. No toolchain rebuild is involved:
# the plugin is compiled against the installation's headers and loaded by its clang.
#
#   plugin/build.sh /path/to/llvm-prefix [output-dir]
#
# Produces abyss_plugin.so (for clang) and abyss_pass.so (for lld, LTO links).
# `abyss` runs the same two compiles on demand, so this script is only needed for
# working on the plugin itself.
set -eu

prefix=${1:?usage: build.sh <llvm-prefix> [output-dir]}
here=$(cd "$(dirname "$0")" && pwd)
config="$prefix/bin/llvm-config"
[ -x "$config" ] || { echo "no llvm-config under $prefix/bin" >&2; exit 1; }

version=$("$config" --version)
out=${2:-"$here/build/$version"}
mkdir -p "$out"

flags=$("$config" --cxxflags)
# shellcheck disable=SC2086
${CXX:-c++} $flags -fPIC -shared -O1 -w "$here/abyss_plugin.cpp" -o "$out/abyss_plugin.so" &
# shellcheck disable=SC2086
${CXX:-c++} $flags -fPIC -shared -O1 -w -DABYSS_PASS_ONLY "$here/abyss_plugin.cpp" -o "$out/abyss_pass.so" &
wait
[ -f "$out/abyss_plugin.so" ] && [ -f "$out/abyss_pass.so" ] || { echo "plugin build failed" >&2; exit 1; }
echo "$out"
