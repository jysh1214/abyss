#!/bin/sh
# Run the plugin build and the end-to-end checks against several LLVM installations:
# the check that abyss really works with every version it says it supports.
#
#   tests/matrix.sh /path/to/llvm-22.1.6 /path/to/llvm-23.1.0
#   ABYSS_LLVM_PREFIXES="/path/a /path/b" tests/matrix.sh
#
# Each argument is an install prefix (with bin/clang and bin/llvm-config). Give the latest
# patch release of every series in `abyss --supported-clang`; a series that is not given
# is reported as untested. A prefix of a version that is not in the list is tested too,
# which is how a new version is tried out, but its failures do not fail the matrix.
#
# ABYSS and ABYSS_RISCV_TOOLCHAIN mean what they mean for tests/e2e.sh.
set -u

here=$(cd "$(dirname "$0")/.." && pwd)
abyss=${ABYSS:-$here/target/debug/abyss}
# Without ABYSS the binary tested is the one cargo builds from the sources as they are:
# one left over from an earlier build would pass or fail for code that is not there.
if [ -z "${ABYSS:-}" ]; then
    (cd "$here" && cargo build -q -p abyss-cli) || { echo "cargo build -p abyss-cli failed"; exit 2; }
fi
[ -x "$abyss" ] || { echo "no abyss binary at $abyss (cargo build -p abyss-cli)"; exit 2; }
# shellcheck disable=SC2086
[ $# -gt 0 ] || set -- ${ABYSS_LLVM_PREFIXES:-}
[ $# -gt 0 ] || { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/abyss-matrix.XXXXXX")
trap 'rm -rf "$work"' EXIT
supported=$("$abyss" --supported-clang | sed -n 's/^  \([0-9][0-9.]*\)\.x .*/\1/p')

failed=0
tested=""
printf '%-11s %-10s %-8s %s\n' "LLVM" "supported" "plugin" "end-to-end"
for prefix in "$@"; do
    clang=$prefix/bin/clang
    if [ ! -x "$clang" ] || [ ! -x "$prefix/bin/llvm-config" ]; then
        printf '%-11s %s\n' "?" "no bin/clang and bin/llvm-config under $prefix"
        failed=1
        continue
    fi
    version=$("$prefix/bin/llvm-config" --version)
    series=${version%.*}
    listed=no
    for s in $supported; do [ "$s" = "$series" ] && listed=yes; done
    tested="$tested $series"

    # The plugin as the repository builds it ...
    if sh "$here/plugin/build.sh" "$prefix" "$work/plugin-$version" >"$work/plugin-$version.log" 2>&1; then
        plugin=ok
    else
        plugin=FAILED
    fi
    # ... and everything else through abyss itself, which builds its own copy of the
    # plugin from the source embedded in the binary. A fresh cache makes sure it does.
    out=$(XDG_CACHE_HOME="$work/cache-$version" ABYSS="$abyss" ABYSS_CLANG="$clang" sh "$here/tests/e2e.sh" 2>&1)
    status=$?
    printf '%-11s %-10s %-8s %s\n' "$version" "$listed" "$plugin" "$(printf '%s\n' "$out" | tail -1)"

    if [ "$plugin" != ok ]; then
        grep -m5 'error' "$work/plugin-$version.log" | sed 's/^/    /'
    fi
    if [ "$status" -ne 0 ]; then
        printf '%s\n' "$out" | grep '^FAIL' | head -12 | sed 's/^/    /'
    fi
    if [ "$plugin" != ok ] || [ "$status" -ne 0 ]; then
        if [ "$listed" = yes ]; then
            failed=1
        else
            echo "    ($version is not in the supported list; this does not fail the matrix)"
        fi
    fi
done

for s in $supported; do
    case " $tested " in
        *" $s "*) ;;
        *) echo "untested: LLVM $s is in the supported list, but no install of it was given" ;;
    esac
done
exit $failed
