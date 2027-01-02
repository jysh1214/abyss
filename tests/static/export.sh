#!/bin/sh
# Write the function bodies of the files in this directory as the compiler plugin sees
# them, for the tests of abyss-check, which run without a compiler:
#
#   tests/static/export.sh /path/to/llvm-prefix
#
# Run it after changing one of the sources here, or the format the plugin writes. The
# end-to-end test builds the same sources through `abyss build`, so a copy that has
# fallen behind the plugin shows there.
set -eu

prefix=${1:?usage: export.sh <llvm-prefix>}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
data="$root/crates/abyss-check/tests/data"
work=$(mktemp -d "${TMPDIR:-/tmp}/abyss-export.XXXXXX")
trap 'rm -rf "$work"' EXIT

sh "$root/plugin/build.sh" "$prefix" "$work/plugin" >/dev/null
mkdir -p "$data"
cd "$root"
for source in tests/static/*.c tests/static/*.cc; do
    name=$(basename "$source")
    case $name in
        *.cc) compiler="$prefix/bin/clang++ -std=c++17" ;;
        *) compiler="$prefix/bin/clang" ;;
    esac
    # shellcheck disable=SC2086
    ABYSS_AST_OUT="$work/$name.jsonl" $compiler -w -fsyntax-only -fplugin="$work/plugin/abyss_plugin.so" "$source"
    # The plugin writes where a file is on this machine; the copy says where it is in
    # the repository.
    sed "s|\"file\":\"$root/|\"file\":\"|" "$work/$name.jsonl" > "$data/$name.jsonl"
    echo "$data/$name.jsonl: $(wc -l < "$data/$name.jsonl") functions"
done
