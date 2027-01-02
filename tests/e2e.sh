#!/bin/sh
# End-to-end check: builds the demo project in a scratch directory in several variants
# and asserts on what abyss reports. Exits non-zero if any check fails.
#
#   ABYSS_CLANG=/path/to/llvm/bin/clang tests/e2e.sh
#   ABYSS_RISCV_TOOLCHAIN=/path/to/riscv-prefix   adds the riscv64 checks
#   ABYSS=/path/to/abyss                          binary under test (default: target/debug/abyss)
#
# Needs gdb. perf is optional (the profile checks are skipped without it). The checks of
# long-running programs start a small TCP server on a port of 127.0.0.1.
set -u

here=$(cd "$(dirname "$0")/.." && pwd)
abyss=${ABYSS:-$here/target/debug/abyss}
clang=${ABYSS_CLANG:?set ABYSS_CLANG to the clang driver to test with}
riscv=${ABYSS_RISCV_TOOLCHAIN:-}
[ -x "$abyss" ] || { echo "no abyss binary at $abyss (cargo build -p abyss-cli)"; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e.XXXXXX")
# The long-running program is a project of its own, beside the demo and not inside it:
# abyss uses the nearest project above the current directory.
served=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e-served.XXXXXX")
# Where the demo's report directory is copied to, and where the demo is hidden meanwhile.
copied=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e-copied.XXXXXX")
away="$work.away"
# The demo once more, built for the RVA23 profile.
profile=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e-rva23.XXXXXX")
# A program that leaks memory.
leaky=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e-leak.XXXXXX")
# Vector code written with intrinsics, for the RVA23 profile.
vectors=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e-rvv.XXXXXX")
# Defects that only the further checks of the asan variant report.
checking=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e-checks.XXXXXX")
# A program whose system calls are recorded.
calling=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e-syscalls.XXXXXX")
# Sources with the defects abyss's own checks report, and sources without.
statics=$(mktemp -d "${TMPDIR:-/tmp}/abyss-e2e-static.XXXXXX")
daemon=""
# On the way out, end whatever still runs from the served project: one check starts a
# server that puts itself in the background, out of abyss's sight.
trap 'cd /; "$abyss" -C "$work" dbg stop >/dev/null 2>&1; [ -n "$daemon" ] && kill "$daemon" 2>/dev/null; pkill -f "^$served/" 2>/dev/null; rm -rf "$work" "$away" "$served" "$copied" "$profile" "$leaky" "$vectors" "$checking" "$calling" "$statics"' EXIT
cp "$here"/examples/demo/*.c "$here"/examples/demo/*.h "$here"/examples/demo/Makefile "$work"/
cd "$work" || exit 2

pass=0
fail=0
out=""

# run NAME CMD...: run a command, keep its output for the `has` checks that follow.
run() {
    name=$1
    shift
    out=$("$@" 2>&1)
    status=$?
    current=$name
}

# has PATTERN: the last output must match the extended regular expression.
has() {
    if printf '%s\n' "$out" | grep -Eq -- "$1"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL [$current] expected /$1/ in:"
        printf '%s\n' "$out" | head -25 | sed 's/^/    /'
    fi
}

# lacks PATTERN: the last output must not match the extended regular expression.
lacks() {
    if printf '%s\n' "$out" | grep -Eq -- "$1"; then
        fail=$((fail + 1))
        echo "FAIL [$current] did not expect /$1/ in:"
        printf '%s\n' "$out" | grep -E -- "$1" | head -5 | sed 's/^/    /'
    else
        pass=$((pass + 1))
    fi
}

ok() {
    if [ "$status" -eq 0 ]; then pass=$((pass + 1)); else fail=$((fail + 1)); echo "FAIL [$current] exit status $status"; printf '%s\n' "$out" | head -15 | sed 's/^/    /'; fi
}

# is TEXT: the last output must be exactly TEXT.
is() {
    if [ -n "$1" ] && [ "$out" = "$1" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL [$current] expected (<) and found (>) differ in:"
        wanted=$(mktemp) && found=$(mktemp) && printf '%s\n' "$1" > "$wanted" && printf '%s\n' "$out" > "$found"
        diff "$wanted" "$found" | grep '^[<>]' | head -12 | sed 's/^/    /'
        rm -f "$wanted" "$found"
    fi
}

# same TEXT: the last output must be exactly TEXT (what the same command printed elsewhere).
same() {
    if [ -n "$1" ] && [ "$out" = "$1" ]; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo "FAIL [$current] the output differs from the one at home:"
        printf '%s\n' "$out" | head -12 | sed 's/^/    /'
    fi
}

if [ -n "$riscv" ]; then
    run init "$abyss" init --clang "$clang" --riscv-toolchain "$riscv"
else
    run init "$abyss" init --clang "$clang"
fi
ok; has 'ok +clang'; has 'ok +plugin'

# ---- plain: compiler facts, remarks, static analysis
run "build plain" "$abyss" build -- make -s 'BUILD={build}'
ok; has 'indexed .*demo'; has 'static analyzer findings: 2'; has "findings of abyss's own checks: 3"; has 'optimization remarks: [0-9]+'
run status "$abyss" status;                          has 'plain +x86_64'
run "fn list" "$abyss" fn list --sort findings;      has 'parse_level'; has 'vec_dot'
run "fn show" "$abyss" fn show vec_norm
has 'double vec_norm\(const struct vec \*v\)'; has 'vec_dot +direct +[0-9]+ +inlined'; has 'loop not vectorized'
run findings "$abyss" findings;                      has 'static +core.NullDereference'; has 'util.c:[0-9]+'
run finding "$abyss" finding 1;                      has 'path +[0-9]+'
run remarks "$abyss" remarks --kind missed --fn vec_dot; has 'loop-vectorize'
run records "$abyss" records;                        has 'shape +struct +40 +8 +16'
run record "$abyss" record shape;                    has 'visible'; has 'enum shape_kind'
run calls "$abyss" calls total_area;                 has 'shape_area'
run callers "$abyss" calls vec_dot --callers;        has 'vec_norm'
run src "$abyss" src vec.c:35;                       has 'sum \+= a->data\[i\]'; has 'vec_dot'
run what "$abyss" what "$("$abyss" --json fn list --grep vec_dot | sed -n 's/.*"addr":"\(0x[0-9a-f]*\)".*/\1/p' | head -1)"
has 'vec_dot'
run dis "$abyss" dis vec_dot;                        has 'mulsd'; has '; vec.c:35'
run cfg "$abyss" cfg vec_dot;                        has 'basic blocks'
run dec "$abyss" dec vec_dot
ok; has 'double vec_dot\(const struct vec \*a, const struct vec \*b\)'; has 'a->len'; has 'return sum;'
run "dec fields" "$abyss" dec shape_area;            has 's->visible'; has 's->kind'
run "dec ub" "$abyss" dec parse_level;               has 'strtol\(text, &end, 10\)'
run query "$abyss" query 'SELECT count(*) AS n FROM src_function'; has '^ *26$'
run schema "$abyss" schema;                          has 'finding_frame'
run "tui frame" "$abyss" tui --dump --size 120x30;   ok; has 'Functions'; has 'vec_dot'; has 'q quit'
# The findings are in the order of the source: the first is one of abyss's own checks,
# with the line it rests on; the second is the analyzer's, with its path.
run "tui finding" "$abyss" tui --dump --keys "2 enter" --size 120x40
has 'abyss.alloc-unchecked'; has 'note: what the finding rests on \(1 line\)'; has 'malloc is called here'
run "tui finding path" "$abyss" tui --dump --keys "2 down enter" --size 120x40; has 'core.NullDereference'; has 'path'
run json "$abyss" --json fn list --limit 2;          has '"more":[0-9]+'
run "bounded" "$abyss" fn list --limit 3;            has 'more rows'

# ---- runs under gdb
run "run crash" "$abyss" run -- demo crash;          has 'killed by SIGSEGV'; has 'crash +SIGSEGV'; has 'asan variant'
run "run probe" "$abyss" run --probe 'vec_push: v->len, v->cap if v->len == v->cap' --probe 'nosuch.c:9: x' -- demo dot 100
has 'exited with status 0'; has '10 hits'; has 'not placed'
run "run timeout" "$abyss" run --timeout 0.5 -- demo dot 9000000; has 'hang +timeout'
# A program started through a symbolic link keeps the link's name, and is still recognised.
ln -s .abyss/variants/plain/build/demo demo-link
run "run via symlink" "$abyss" run -- ./demo-link shapes; has 'run [0-9]+ \(plain\): exited with status 0'
run "symlink argv" "$abyss" --json runs --limit 1;         has 'demo-link.*shapes'
run runs "$abyss" runs;                              has 'timeout'; has 'signaled'
run "runs show" "$abyss" runs show 2;                has 'loaded modules'; has 'libc'

# ---- asan: same sources, memory and UB findings with stacks and locals
run "build asan" "$abyss" build -V asan -- make -s 'BUILD={build}'
ok; has 'variant asan'
run "asan overflow" "$abyss" run -V asan -- demo overflow
has 'sanitizer report'; has 'heap-buffer-overflow +copy_label'
run "asan crash" "$abyss" run -V asan -- demo crash; has 'stack-buffer-overflow +first_negative'
run "ubsan" "$abyss" run -V asan -- demo shift;      has 'invalid-shift-exponent'; has 'signed-integer-overflow'
id=$("$abyss" --json findings --facet asan --fn copy_label | sed -n 's/.*"id":\([0-9]*\).*/\1/p' | head -1)
run "asan finding" "$abyss" finding "${id:-0}"
has 'access +[0-9]+ +copy_label'; has 'allocated +[0-9]+'; has 'locals +[0-9]+'
run "fn findings" "$abyss" fn show copy_label;       has 'asan +heap-buffer-overflow'

# ---- lto: whole-program facts
run "build lto" "$abyss" build -V lto -- make -s 'BUILD={build}'
ok; has '[0-9]+ functions after LTO'
run "lto calls" "$abyss" -V lto calls main --source ir-lto; has 'printf'
run "lto static" "$abyss" -V lto bins;               has ' 1 +1 '

# ---- profile
if command -v perf >/dev/null 2>&1; then
    run "prof record" "$abyss" prof record -- demo dot 300000
    if printf '%s' "$out" | grep -q 'could not open a sampling event'; then
        echo "skip: perf cannot sample here"
    else
        has 'samples'; has 'vec_dot'
        run "prof lines" "$abyss" prof lines vec_dot;   has 'vec.c'
        run "prof callers" "$abyss" prof callers vec_dot; has 'main'
        run "dis samples" "$abyss" dis vec_dot;         has 'samples column'
    fi
else
    echo "skip: perf not installed"
fi
run "prof gdb" "$abyss" prof record --sampler gdb --interval 10 -- demo dot 1500000; has 'gdb sampler'; has 'vec_'

# ---- debug session
run "dbg start" "$abyss" dbg start -- demo shapes;   has 'session s1 started'; has 'main at .*main.c'
run "dbg break" "$abyss" dbg break shape_area;       has 'breakpoint 2'
run "dbg continue" "$abyss" dbg continue;            has 'shape_area at .*shape.c'
run "dbg print" "$abyss" dbg print 's->kind';        has 'SHAPE_CIRCLE'
run "dbg bt" "$abyss" dbg bt;                        has '#0 +shape_area'; has 'main at'
run "dbg bad" "$abyss" dbg print nosuchvar;          has 'error:'
run "dbg stop" "$abyss" dbg stop;                    has 'session ended'
run "dbg gone" "$abyss" dbg next;                    has 'no debug session|session has ended'

# ---- riscv64
if [ -n "$riscv" ]; then
    run "build riscv" "$abyss" build -V plain@riscv64 -- make -s 'BUILD={build}'
    ok; has 'variant plain@riscv64'
    run "riscv bins" "$abyss" -V plain@riscv64 bins;             has 'riscv64'
    run "riscv dis" "$abyss" -V plain@riscv64 dis vec_dot;       has 'fmul|fmadd'; has '; vec.c:35'
    run "riscv dec" "$abyss" -V plain@riscv64 dec vec_dot
    ok; has 'double vec_dot\(const struct vec \*a, const struct vec \*b\)'; has 'b->len'; has 'return sum;'
    run "riscv run" "$abyss" run -V plain@riscv64 --probe 'shape_area: s->kind' -- demo shapes
    has 'exited with status 0'; has 'SHAPE_RECT'
    run "riscv prof" "$abyss" prof record -V plain@riscv64 -- demo dot 100000; has 'qemu plugin'; has 'vec_dot'
    run "build riscv lto" "$abyss" build -V lto@riscv64 -- make -s 'BUILD={build}'
    ok; has 'functions after LTO'
    # Sanitizers for riscv64 need compiler-rt for that target in the LLVM install
    # (tools/riscv64-compiler-rt.sh adds it).
    if "$abyss" doctor | grep -Eq 'ok +sanitizer runtime \(riscv64\)'; then
        run "build riscv asan" "$abyss" build -V asan@riscv64 -- make -s 'BUILD={build}'
        ok; has 'variant asan@riscv64'
        run "riscv asan" "$abyss" run -V asan@riscv64 -- demo overflow
        has 'sanitizer report'; has 'heap-buffer-overflow +copy_label'
        run "riscv asan stack" "$abyss" run -V asan@riscv64 -- demo crash; has 'stack-buffer-overflow +first_negative'
        run "riscv ubsan" "$abyss" run -V asan@riscv64 -- demo shift;      has 'invalid-shift-exponent'
        run "riscv libc frames" "$abyss" query "SELECT function FROM finding_frame WHERE function LIKE '__libc_start%' AND finding_id IN (SELECT f.id FROM finding f JOIN variant v ON v.id = f.variant_id WHERE v.name = 'asan@riscv64')"
        has '__libc_start'
    else
        echo "skip: riscv64 sanitizers (no compiler-rt for riscv64 in the LLVM install)"
    fi
else
    echo "skip: riscv64 (set ABYSS_RISCV_TOOLCHAIN)"
fi

# ---- coverage: a variant of its own; each run adds which lines, functions and branches ran
cd "$work" || exit 2
run "build cov" "$abyss" build -V cov -- make -s 'BUILD={build}';   ok; has 'variant cov'
run "cov run" "$abyss" run -V cov -- demo dot 100
has 'exited with status 0'; has 'coverage: [0-9]+ of [0-9]+ lines \([0-9.]+%\), [0-9]+ of 26 functions'
cov_run=$(printf '%s\n' "$out" | sed -n 's/^run \([0-9]*\) (cov).*/\1/p')
run "cov files" "$abyss" cov;                        ok; has 'coverage of cov \(1 run\)'; has '^vec\.c '; has 'fn_missed'
run "cov fn missed" "$abyss" cov fn --missed;        ok; has 'histogram_sum +0 '; lacks 'vec_dot'
run "cov fn" "$abyss" cov fn --grep vec_dot;         ok; has 'vec_dot +[0-9]+ +7 +0 +vec\.c:31'
run "cov lines" "$abyss" cov lines vec_dot;          ok; has 'sum \+= a->data\[i\] \* b->data\[i\]'; has ' 2/2 '
# A run that crashes still leaves its counts, and the runs add up.
run "cov crash" "$abyss" run -V cov -- demo crash;   has 'killed by SIGSEGV'; has 'coverage: [0-9]+ of [0-9]+ lines'
run "cov together" "$abyss" cov;                     ok; has '2 runs together'; has '^main\.c '
run "cov one run" "$abyss" cov --run "${cov_run:-0}"; ok; has "coverage of cov \(run ${cov_run:-0}\)"
run "cov missed lines" "$abyss" cov lines main.c --missed; ok; has 'return run_hist'; has ' 0/2 '
run "cov json" "$abyss" --json cov fn --missed;      has '"function"'; has 'histogram_sum'
run "cov in fn show" "$abyss" fn show vec_dot;       has '\[coverage\]'; has 'never_ran'
run "cov in src" "$abyss" src vec.c:35;              has 'times_run'
run "cov of another variant" "$abyss" -V asan cov;   has 'not built for coverage'
# For riscv64 the LLVM install needs compiler-rt for that target, as the sanitizers do.
if [ -n "$riscv" ] && "$abyss" doctor | grep -Eq 'ok +coverage runtime \(riscv64\)'; then
    run "build cov riscv" "$abyss" build -V cov@riscv64 -- make -s 'BUILD={build}'; ok
    run "cov run riscv" "$abyss" run -V cov@riscv64 -- demo dot 100
    has 'exited with status 0'; has 'coverage: [0-9]+ of [0-9]+ lines'
    run "cov fn riscv" "$abyss" -V cov@riscv64 cov fn --grep vec_dot; ok; has 'vec_dot +[0-9]+ +7 +0 '
elif [ -n "$riscv" ]; then
    echo "skip: riscv64 coverage (no compiler-rt for riscv64 in the LLVM install)"
fi

# ---- the report directory copied elsewhere: everything must read the same from it alone
# A binary outside .abyss as well: built in the source tree and indexed by hand.
cd "$work" || exit 2
"$clang" -O1 -g util.c vec.c shape.c main.c -lm -o demo-intree 2>/dev/null
run "index in-tree" "$abyss" index -V tsan demo-intree;   ok; has 'indexed demo-intree'
home_dis=$("$abyss" dis vec_dot 2>&1)
home_dec=$("$abyss" dec vec_dot 2>&1)
home_src=$("$abyss" src vec.c:34 2>&1)
home_asan=$("$abyss" -V asan dis copy_label 2>&1)
home_intree=$("$abyss" -V tsan dec shape_area 2>&1)
home_finding=$("$abyss" finding "${id:-0}" 2>&1)
home_fn=$("$abyss" fn show vec_dot 2>&1)
home_cov=$("$abyss" cov lines vec_dot 2>&1)
overflows=$("$abyss" query "SELECT count(DISTINCT fingerprint) FROM finding WHERE rule = 'heap-buffer-overflow'" 2>&1 | tail -1)
cp -r "$work/.abyss" "$copied/.abyss"
# Nothing of the project may be reachable at its old place: the sources, the in-tree
# binary and the original report directory are all out of the way.
cd / && mv "$work" "$away" || exit 2
run "copied: status" "$abyss" -C "$copied" status;                  ok; has 'plain +x86_64|plain +riscv64'
run "copied: dis" "$abyss" -C "$copied" dis vec_dot;                ok; same "$home_dis"; has '; vec.c:3[0-9]  [a-z]'
run "copied: dec" "$abyss" -C "$copied" dec vec_dot;                ok; same "$home_dec"
run "copied: src" "$abyss" -C "$copied" src vec.c:34;               ok; same "$home_src"
run "copied: dis asan" "$abyss" -C "$copied" -V asan dis copy_label; ok; same "$home_asan"
run "copied: in-tree binary" "$abyss" -C "$copied" -V tsan dec shape_area; ok; same "$home_intree"
run "copied: finding" "$abyss" -C "$copied" finding "${id:-0}";     ok; same "$home_finding"
run "copied: fn show" "$abyss" -C "$copied" fn show vec_dot;        ok; same "$home_fn"
run "copied: coverage" "$abyss" -C "$copied" cov lines vec_dot;     ok; same "$home_cov"; has 'sum \+= a->data'
run "copied: tui" "$abyss" -C "$copied" tui --dump --size 160x45 --keys enter; ok; has 'Disassembly'; has ' [0-9]+ │ '
# Reading changed nothing; a run in the new place makes the report belong there, and a
# defect found again by a binary built at home is the same finding, not a new one.
run "copied: untouched" "$abyss" -C "$copied" query "SELECT value FROM meta WHERE key = 'project_root'"; has "^$work\$"
run "copied: run" "$abyss" -C "$copied" run -V asan -- demo overflow
has 'the report was written in'; has 'heap-buffer-overflow +copy_label'
run "copied: settled" "$abyss" -C "$copied" query "SELECT count(*) FROM file WHERE instr(path, '$work/') > 0"; has '^ *0$'
run "copied: one finding" "$abyss" -C "$copied" query "SELECT count(DISTINCT fingerprint) FROM finding WHERE rule = 'heap-buffer-overflow'"
has "^${overflows:-x}\$"
run "copied: dis after" "$abyss" -C "$copied" dis vec_dot;          ok; same "$home_dis"
mv "$away" "$work" || exit 2
# At home nothing changed either.
run "home again" "$abyss" -C "$work" dis vec_dot;                    ok; same "$home_dis"

# ---- long-running programs: served, then asked to stop
cp "$here"/tests/daemon/srvd.c "$served"/
cd "$served" || exit 2
port=$((20000 + $$ % 20000))
send=".abyss/variants/plain/build/srvd --send $port"
build_daemon='mkdir -p {build} && $CC -O1 srvd.c -o {build}/srvd'
if [ -n "$riscv" ]; then
    run "daemon init" "$abyss" init --clang "$clang" --riscv-toolchain "$riscv"
else
    run "daemon init" "$abyss" init --clang "$clang"
fi
ok
run "daemon build" "$abyss" build --no-analyze -- sh -c "$build_daemon";              ok; has 'indexed .*srvd'
run "daemon build asan" "$abyss" build -V asan --no-analyze -- sh -c "$build_daemon"; ok; has 'indexed .*srvd'

run "serve for" "$abyss" run --for 1 -- srvd "$port"
ok; has 'served 1\.[0-9]s, then stopped with SIGTERM \(exit status 0\)'; has 'stopping after 0 requests'
run "serve while" "$abyss" run -V asan --ready-port "$port" --while "$send 'shift 40' 'work 5'" -- srvd "$port"
ok; has 'then stopped with SIGTERM \(exit status 0\)'; has 'client .*exit status 0'
has 'ubsan +invalid-shift-exponent +handle'; has 'shifted 256'; has 'stopping after 2 requests'
run "serve json" "$abyss" --json run --for 1 -- srvd "$port"
has '"status":"stopped"'; has '"stop_signal":"SIGTERM"'
run "serve until it breaks" "$abyss" run -V asan --ready-port "$port" --while "$send 'name a-name-longer-than-eight-bytes'" -- srvd "$port"
has 'stopped by a sanitizer report'; has 'heap-buffer-overflow +greet'
run "serve, no handler" "$abyss" run --for 1 -- srvd "$port" --no-handler
has 'stopped with SIGTERM \(ended by the signal\)'
run "serve, other signal" "$abyss" run --for 1 --stop-signal INT -- srvd "$port"
has 'stopped with SIGINT \(exit status 0\)'
run "serve, stop ignored" "$abyss" run --for 1 --stop-grace 1 -- srvd "$port" --ignore-term
has 'did not stop when asked to'; has 'hang +stop-timeout +main'
run "serve, client ends it" "$abyss" run --ready-port "$port" --while "$send 'work 1' quit" -- srvd "$port"
has 'exited with status 0'; has 'bye'
run "serve, slow client" "$abyss" run --ready-port "$port" --for 1 --while "sleep 30" -- srvd "$port"
has 'stopped after 1\.[0-9]s, before it finished'; has 'then stopped with SIGTERM'
run "serve, forks away" "$abyss" run --for 1 -- srvd "$port" --background
has 'exited with status 0'; has 'foreground option'
# That one now holds the port, which must not pass for the next program being ready.
run "serve, port taken" "$abyss" run --ready-port "$port" --for 1 -- srvd "$port"; has 'already accepts connections'
# That one is still running, out of abyss's sight: end it through its own protocol.
run "forked server ends" $send quit; ok; has 'bye'
run "not served" "$abyss" run --timeout 1 -- srvd "$port";            has 'hang +timeout'; has 'hint: .*--for'
run "serve options alone" "$abyss" run --ready-port "$port" -- srvd "$port"; has 'add --for'
run "serve bad signal" "$abyss" run --for 1 --stop-signal KILL -- srvd "$port"; has 'unknown stop signal'
run "serve runs" "$abyss" runs;                                        has ' stopped '
run "serve run shown" "$abyss" runs show 1;                            has 'stopped'; has 'served 1\.[0-9]s until SIGTERM'

run "prof serve gdb" "$abyss" prof record --sampler gdb --interval 10 --ready-port "$port" --while "$send 'work 400'" -- srvd "$port"
has 'gdb sampler'; has 'burn'; has 'then stopped with SIGTERM'
if command -v perf >/dev/null 2>&1 && ! "$abyss" prof record -- srvd 2>&1 | grep -q 'could not open a sampling event'; then
    run "prof serve" "$abyss" prof record --ready-port "$port" --while "$send 'work 300'" -- srvd "$port"
    ok; has '[0-9]+ samples'; has 'burn'; has 'then stopped with SIGTERM \(exit status 0\)'
    .abyss/variants/plain/build/srvd "$port" >/dev/null 2>&1 &
    daemon=$!
    sleep 0.5
    run "prof attach" "$abyss" prof record --pid "$daemon" --while "$send 'work 300'"
    ok; has "perf attached to process $daemon"; has 'burn'; has 'client .*exit status 0'
    run "prof attach for" "$abyss" prof record --pid "$daemon" --for 0.5; ok; has 'for 0\.[0-9]s'
    # Sampling must leave the process as it found it.
    run "prof attach leaves it running" kill -0 "$daemon"; ok
    run "prof attach options" "$abyss" prof record --pid "$daemon" --stop-signal INT; has 'does not apply with --pid'
    kill "$daemon" 2>/dev/null
    wait "$daemon" 2>/dev/null
    daemon=""
    run "prof attach nobody" "$abyss" prof record --pid 999999999; has 'cannot look at process'
else
    echo "skip: perf profiles of a long-running program"
fi

if [ -n "$riscv" ]; then
    run "daemon build riscv" "$abyss" build -V plain@riscv64 --no-analyze -- sh -c "$build_daemon"; ok
    run "riscv serve" "$abyss" run -V plain@riscv64 --ready-port "$port" --while "$send 'work 5' 'shift 3'" -- srvd "$port"
    has 'then stopped with SIGTERM \(exit status 0\)'; has 'shifted 8'; has 'stopping after 2 requests'
    run "riscv serve, no handler" "$abyss" run -V plain@riscv64 --for 1 -- srvd "$port" --no-handler
    has 'stopped with SIGTERM \(ended by the signal\)'
    run "riscv prof serve" "$abyss" prof record -V plain@riscv64 --ready-port "$port" --while "$send 'work 100'" -- srvd "$port"
    has 'qemu plugin'; has 'burn'; has 'then stopped with SIGTERM'
    # Ended by the signal, the emulator runs no exit code: the profile must still resolve.
    run "riscv prof serve, no handler" "$abyss" prof record -V plain@riscv64 --ready-port "$port" --while "$send 'work 100'" -- srvd "$port" --no-handler
    has 'ended by the signal'; has 'burn'
fi

# ---- memory leaks: found when a run of the asan variant exits, with the program's own
# exit status and output left as they are. The check needs this machine's ptrace, so it
# is for programs built for this machine.
cp "$here"/tests/leak/leak.c "$leaky"/
cd "$leaky" || exit 2
run "leak init" "$abyss" init --clang "$clang";      ok
run "leak build" "$abyss" build -V asan --no-analyze -- sh -c 'mkdir -p {build} && $CC -O1 leak.c -o {build}/leak'
ok; has 'indexed .*leak'
run "leak run" "$abyss" run -V asan -- leak
has 'exited with status 3'; has 'leak +memory-leak +dup_label +leak\.c:[0-9]+ +15 bytes in 3 objects'
has 'memory-leak +pair .* 32 bytes in 1 object'; has 'indirect-leak +pair .* 100 bytes'; has 'done kept'; lacks 'fatal error'
leak_id=$(printf '%s\n' "$out" | sed -n 's/^ *\([0-9]*\) *leak *memory-leak *dup_label.*/\1/p' | head -1)
run "leak findings" "$abyss" findings --facet leak;  ok; has 'memory-leak +warning'; has 'indirect-leak'
run "leak finding" "$abyss" finding "${leak_id:-0}"; ok; has 'allocated +[0-9]+ +dup_label +leak\.c'; has 'allocated +[0-9]+ +lose'
# The same leaks again are the same findings; a run without leaks reports none.
run "leak again" "$abyss" run -V asan -- leak;       has 'exited with status 3'
run "leak once" "$abyss" query "SELECT count(DISTINCT fingerprint) FROM finding WHERE facet = 'leak'"; has '^ *3$'
run "no leak" "$abyss" run -V asan -- leak clean;    has 'exited with status 0'; has 'done kept'; lacks 'memory-leak'

# ---- the asan variant checks more than AddressSanitizer and UBSan's `undefined` group,
# and more still when a build asks for it. The C++ object with the type check is linked
# three ways: into a C++ program, into a C program that names the C++ library, and as a
# shared library, which gets the check only on request: a C program that loads it has
# no place for the check's part of the runtime and would not link.
cp "$here"/tests/checks/* "$checking"/
cd "$checking" || exit 2
build_checks='mkdir -p {build} && $CC -O1 checks.c -o {build}/checks &&
    $CXX -O1 -DWITH_MAIN types.cc -o {build}/types &&
    $CXX -O1 -c types.cc -o {build}/types.o && $CC -O1 host.c {build}/types.o -lstdc++ -o {build}/mixed &&
    $CXX -O1 -fPIC -shared types.cc -o {build}/libtypes.so &&
    $CC -O1 host.c -L{build} -ltypes -Wl,-rpath,{build} -o {build}/loaded &&
    $CC -O1 -c host.c -o {build}/host.o && $CXX {build}/host.o -L{build} -ltypes -Wl,-rpath,{build} -o {build}/plugged &&
    $CXX -O1 order.cc late.cc -o {build}/order'
build_asked='mkdir -p {build} && $CC -O1 checks.c -o {build}/checks &&
    $CXX -O1 -fPIC -shared types.cc -o {build}/libtypes.so &&
    $CC -O1 -c host.c -o {build}/host.o && $CXX {build}/host.o -L{build} -ltypes -Wl,-rpath,{build} -o {build}/plugged'
asked=pointer-compare,pointer-subtract,float-divide-by-zero,unsigned-integer-overflow,implicit-conversion,auto-var-init,vptr
if [ -n "$riscv" ]; then
    run "checks init" "$abyss" init --clang "$clang" --riscv-toolchain "$riscv"
else
    run "checks init" "$abyss" init --clang "$clang"
fi
ok
# checks VARIANT: what every build of the variant reports, then what a build reports
# that was asked for the other checks.
checks() {
    v=$1
    run "checks build $v" "$abyss" build -V "$v" --no-analyze -- sh -c "$build_checks"
    ok; has 'indexed .*checks'; has 'indexed .*loaded'; lacks 'other flags'
    run "checks status $v" "$abyss" --wide status;  has 'fsanitize=address,undefined,local-bounds,nullability,vptr '
    run "checks far $v" "$abyss" run -V "$v" -- checks far
    has 'exited with status 0'; has 'ubsan +local-out-of-bounds +far +checks\.c:[0-9]+'; has 'far done'
    run "checks nonnull $v" "$abyss" run -V "$v" -- checks nonnull;   has 'ubsan +invalid-null-argument +nonnull'
    run "checks types $v" "$abyss" run -V "$v" -- types
    has 'exited with status 0'; has 'ubsan +dynamic-type-mismatch +misuse'; has 'area 12'; lacks 'memory-leak'
    run "checks C link $v" "$abyss" run -V "$v" -- mixed;             has 'ubsan +dynamic-type-mismatch +misuse'
    run "checks C loads C++ $v" "$abyss" run -V "$v" -- loaded
    has 'exited with status 0'; has 'area 12'; lacks 'dynamic-type-mismatch'
    run "checks library $v" "$abyss" run -V "$v" -- plugged;          has 'area 12'; lacks 'dynamic-type-mismatch'
    run "checks order $v" "$abyss" run -V "$v" -- order;              has 'asan +initialization-order-fiasco +peek'
    # Not reported unless asked for.
    run "checks compare, not asked $v" "$abyss" run -V "$v" -- checks compare
    has 'exited with status 0'; lacks 'invalid-pointer-pair'
    run "checks uninit, not asked $v" "$abyss" run -V "$v" -- checks uninit;   has 'exited with status 0'; has 'uninit done'

    run "checks build asked $v" "$abyss" build -V "$v" --no-analyze --check "$asked" -- sh -c "$build_asked"
    ok; has 'indexed .*checks'; has 'note: abyss adds other flags to this variant'
    run "checks asked status $v" "$abyss" --wide status
    has 'nullability,vptr,pointer-compare,pointer-subtract,float-divide-by-zero,unsigned-integer-overflow,implicit-conversion '
    has 'ftrivial-auto-var-init=pattern'
    run "checks compare $v" "$abyss" run -V "$v" -- checks compare;   has 'asan +invalid-pointer-pair +compare'
    run "checks subtract $v" "$abyss" run -V "$v" -- checks subtract; has 'asan +invalid-pointer-pair +subtract'
    run "checks fdiv $v" "$abyss" run -V "$v" -- checks fdiv;         has 'ubsan +float-divide-by-zero +fdiv'
    run "checks wrap $v" "$abyss" run -V "$v" -- checks wrap;         has 'ubsan +unsigned-integer-overflow +wrap'
    run "checks narrow $v" "$abyss" run -V "$v" -- checks narrow;     has 'ubsan +implicit-signed-integer-truncation +narrow'
    run "checks uninit $v" "$abyss" run -V "$v" -- checks uninit;     has 'killed by SIGSEGV'; has 'crash +SIGSEGV +uninit'
    run "checks library asked $v" "$abyss" run -V "$v" -- plugged;    has 'ubsan +dynamic-type-mismatch +misuse'
    # Still there, with what was asked for.
    run "checks far asked $v" "$abyss" run -V "$v" -- checks far;     has 'ubsan +local-out-of-bounds +far'
}
checks asan
run "checks other variant" "$abyss" build --check vptr -- true;              has 'adds checks to the asan variant'
run "checks unknown" "$abyss" build -V asan --check memory -- true;          has 'unknown check .memory.'; has 'auto-var-init'
if [ -n "$riscv" ] && "$abyss" doctor | grep -Eq 'ok +sanitizer runtime \(riscv64\)'; then
    checks asan@riscv64
fi

# ---- system calls as a probe: what the program asked of the kernel and what came back.
# Run directly, GDB stops the program at each call; in the emulator the calls are read
# from the emulator's own log, and the program is not stopped.
cp "$here"/tests/syscalls/files.c "$calling"/
cd "$calling" || exit 2
build_calls='mkdir -p {build} && $CC -O1 -pthread files.c -o {build}/files'
if [ -n "$riscv" ]; then
    run "syscall init" "$abyss" init --clang "$clang" --riscv-toolchain "$riscv"
else
    run "syscall init" "$abyss" init --clang "$clang"
fi
ok
run "syscall build" "$abyss" build --no-analyze -- sh -c "$build_calls";   ok; has 'indexed .*files'
run "syscall files" "$abyss" run --syscall openat -- files
has 'exited with status 0'; has 'probe [0-9]+ at syscall openat'; has 'files done'
has 'openat\(AT_FDCWD, "/nonexistent/abyss-e2e", 0, 0\) +-1 ENOENT'; has 'openat\(AT_FDCWD, "/dev/null", 0x1, 0\) +[0-9]+$'
calls_id=$(printf '%s\n' "$out" | sed -n 's/^\[probe \([0-9]*\) at syscall openat\]$/\1/p')
run "syscall listed" "$abyss" --wide probe "${calls_id:-0}"
ok; has 'seq +thread +call +result'; has ' 1 +openat\(AT_FDCWD, "/nonexistent/abyss-e2e", 0, 0\) +-1 ENOENT'
run "syscall two probes" "$abyss" run --syscall write,close --syscall group:process -- files
has 'probe [0-9]+ at syscall write,close'; has 'write\([0-9]+, 0x[0-9a-f]+, 4\) +4$'; has 'close\([0-9]+\) +0$'
has 'probe [0-9]+ at syscall group:process'; has 'exit_group\(0\) +does not return'
run "syscall limit" "$abyss" run --syscall all --max-hits 3 -- files
has 'exited with status 0'; has '3 hits \(recorded the first 3; raise --max-hits for more\)'
run "syscall unknown" "$abyss" run --syscall openat,nosuchcall -- files;   has "not placed: Unknown syscall name 'nosuchcall'"
run "syscall and a probe" "$abyss" run --syscall openat --probe 'use_files: unused' -- files
has 'probe [0-9]+ at use_files'; has '1 hits'; has '"/dev/null"'
run "syscall threads" "$abyss" run --syscall openat,write -- files threads
has 'exited with status 0'; has 'files done'
run "syscall threads listed" "$abyss" --wide query "SELECT h.thread, count(*) FROM probe_hit h WHERE h.probe_id = (SELECT max(id) FROM probe) AND json_extract(h.vals, '\$[0]') LIKE 'write(%, 4)' AND json_extract(h.vals, '\$[1]') = '4' GROUP BY h.thread"
has '^ *2 +1$'; has '^ *3 +1$'
if [ -n "$riscv" ]; then
    run "syscall build riscv" "$abyss" build -V plain@riscv64 --no-analyze -- sh -c "$build_calls"; ok
    run "riscv syscall files" "$abyss" run -V plain@riscv64 --syscall openat -- files
    has 'exited with status 0'; has 'files done'
    has 'openat\(AT_FDCWD,"/nonexistent/abyss-e2e",O_RDONLY\) +-1 ENOENT'; has 'openat\(AT_FDCWD,"/dev/null",O_WRONLY\) +[0-9]+$'
    run "riscv syscall groups" "$abyss" run -V plain@riscv64 --syscall write,close --syscall group:process -- files
    has 'write\([0-9]+,0x[0-9a-f]+,4\) +4$'; has 'exit_group\(0\) +does not return'
    run "riscv syscall limit" "$abyss" run -V plain@riscv64 --syscall all --max-hits 3 -- files
    has '3 hits \(recorded the first 3; raise --max-hits for more\)'
    run "riscv syscall unknown" "$abyss" run -V plain@riscv64 --syscall nosuchcall -- files; has "not placed: Unknown syscall name"
    # Two threads in the emulator: the program runs as it would without the probe.
    run "riscv syscall threads" "$abyss" run -V plain@riscv64 --syscall openat,write -- files threads
    has 'exited with status 0'; has 'files done'; has '"/dev/null"'
    run "riscv syscall log removed" sh -c 'ls .abyss/runs/*/syscalls.log 2>/dev/null | wc -l';  has '^0$'
fi

# ---- riscv64 built for the RVA23 profile: the vector extension, bit manipulation and
# the other extensions it adds to RV64GC, from the build to the profile
if [ -n "$riscv" ]; then
    cp "$here"/examples/demo/*.c "$here"/examples/demo/*.h "$here"/examples/demo/Makefile "$profile"/
    cd "$profile" || exit 2
    run "rva23 init" "$abyss" init --clang "$clang" --riscv-toolchain "$riscv"
    run "rva23 build" "$abyss" build -V plain@riscv64 -- make -s 'BUILD={build}' 'CFLAGS=-O2 -march=rva23u64'
    ok; has 'variant plain@riscv64'
    run "rva23 dis" "$abyss" -V plain@riscv64 dis vec_dot
    ok; has 'vsetvli a[0-9], a[0-9], e64'; has 'sh3add'; has 'vle64\.v'; lacks '\.byte|unknown'
    run "rva23 dec" "$abyss" -V plain@riscv64 dec vec_dot
    ok; has 'vsetvli_e64_m[1-8]_ta_ma\('; has 'vle64_v\('; has 'do \{'; lacks '__asm'
    # Every function of the program: none of its instructions is left as text.
    run "rva23 dec all" sh -c "for f in vec_dot checksum total_area first_negative main; do '$abyss' -V plain@riscv64 dec \$f || exit 1; done"
    ok; lacks '__asm|no semantics'
    run "rva23 run" "$abyss" run -V plain@riscv64 -- demo dot 1000
    has 'exited with status 0'; has 'acc='
    run "rva23 prof" "$abyss" prof record -V plain@riscv64 -- demo dot 100000
    has 'qemu plugin'; has 'vec_dot'

    # Vector code written with intrinsics, with its debug information: vectors as
    # arguments and results, a vector kept in the frame across a call, the rounding
    # mode of the fixed-point instructions, half precision.
    cp "$here"/tests/rvv/rvv.c "$vectors"/
    cd "$vectors" || exit 2
    build_rvv='mkdir -p {build} && $CC $OPT -march=rva23u64 rvv.c -o {build}/rvv'
    run "rvv init" "$abyss" init --clang "$clang" --riscv-toolchain "$riscv"
    run "rvv build" env OPT=-O2 "$abyss" build -V plain@riscv64 --no-analyze -- sh -c "$build_rvv"
    ok; has 'indexed .*rvv'
    run "rvv arguments" "$abyss" -V plain@riscv64 dec vadd3
    ok; has 'vint32m1_t vadd3\(vint32m1_t a, vint32m1_t b, vint32m1_t c, size_t vl\)'
    has 'return vadd_vv\(vadd_vv\(a, b, v[0-9]+\), c, v[0-9]+\);'; lacks 'warning'
    run "rvv frame" "$abyss" -V plain@riscv64 dec keep_across_call
    ok; has 'note\(\);'; has 'return vmul_vv\(vadd_vv\(a, b, '; lacks 'warning|vlenb|vs1r|__asm'
    run "rvv call" "$abyss" -V plain@riscv64 dec user
    ok; has 'vse32_v\(vlib_add\(v[0-9]+, v[0-9]+, vl\), d, '; lacks 'warning'
    run "rvv rounding" "$abyss" -V plain@riscv64 dec two_modes
    ok; has 'vaaddu_vv\(v[0-9]+, v[0-9]+, rnu, vl\)'; has 'vaaddu_vv\(v[0-9]+, v[0-9]+, rdn, vl\)'; lacks 'csr|warning'
    has 'vuint8m1_t v[0-9]+ = vle8_v\(a, vl\);'
    run "rvv half" "$abyss" -V plain@riscv64 dec half_add
    ok; has '_Float16 half_add\(_Float16 a, _Float16 b\)'; has 'return \(_Float16\)\(\(float\)a \+ \(float\)b\);'
    run "rvv run" "$abyss" run -V plain@riscv64 -- rvv
    has 'exited with status 0'; has 'sum=83119 half=3.75 calls=1'
    # Unoptimized, every vector lives in the part of the frame whose size the machine
    # decides: the debug information places the variables there, and they are named.
    run "rvv build O0" env OPT=-O0 "$abyss" build -V plain@riscv64 --no-analyze -- sh -c "$build_rvv"
    ok; has 'indexed .*rvv'
    run "rvv O0 locals" "$abyss" -V plain@riscv64 dec two_modes
    ok; has 'vuint8m1_t up = vaaddu_vv'; has 'rnu'; has 'vuint8m1_t dn = vaaddu_vv'; has 'rdn'; lacks 'vlenb|computed amount'
    run "rvv O0 frame" "$abyss" -V plain@riscv64 dec keep_across_call
    ok; has 'note\(\);'; has 'return vmul_vv'; lacks 'vlenb|computed amount'
    run "rvv O0 run" "$abyss" run -V plain@riscv64 -- rvv
    has 'exited with status 0'; has 'sum=83119 half=3.75 calls=1'
fi

# ---- abyss's own static checks: a finding on every line of the sources that asks for
# one, and on no other. The checks read what the plugin writes of each function, so this
# is also where a plugin that no longer agrees with them shows.
cp "$here"/tests/static/*.c "$here"/tests/static/*.cc "$statics"/
cd "$statics" || exit 2
build_static='mkdir -p {build} && for f in defects clean; do
    $CC -O1 -w -c $f.c -o {build}/$f.o && $CXX -std=c++17 -O1 -w -c $f.cc -o {build}/$f.xx.o || exit 1; done'
# "rule file:line" for every line that ends in "expect: RULE".
static_wanted=$(grep -nE '// expect: [a-z-]+$' defects.c defects.cc clean.c clean.cc |
    sed -E 's/^([^:]+):([0-9]+):.*expect: ([a-z-]+)$/abyss.\3 \1:\2/' | sort -u)
# static_found VARIANT: the same for the findings of abyss's own checks in the report.
static_found() {
    "$abyss" -V "$1" findings --facet static --json --limit 5000 | tr '{' '\n' |
        sed -n 's/.*"loc":"\([^"]*\)".*"rule":"\(abyss\.[^"]*\)".*/\2 \1/p' | sort -u
}
if [ -n "$riscv" ]; then
    run "static init" "$abyss" init --clang "$clang" --riscv-toolchain "$riscv"
else
    run "static init" "$abyss" init --clang "$clang"
fi
ok
# Quick: abyss's own checks, without the clang static analyzer.
run "static build quick" "$abyss" build --analyze quick -- sh -c "$build_static"
ok; has 'static analyzer findings: 0'; has "findings of abyss's own checks: [1-9][0-9]+"
run "static findings quick" static_found plain;                    is "$static_wanted"
run "static listed" "$abyss" --wide findings --fn index_loop
has "abyss\.array-index +warning +plain +1 +index_loop +defects\.c:[0-9]+ +the index reaches 10, outside 'a', which has 10 elements"
static_id=$(printf '%s\n' "$out" | sed -n 's/^ *\([0-9]*\) *static *abyss\.array-index.*/\1/p' | head -1)
run "static finding" "$abyss" finding "${static_id:-0}"
ok; has 'rule: abyss\.array-index'; has "note +0 +index_loop +defects\.c:[0-9]+ .*'i' goes from 0 to 10 in this loop"
run "static by file" "$abyss" findings --file clean.c;             lacks 'abyss\.'
run "static by file" "$abyss" findings --file clean.cc;            lacks 'abyss\.'
# In full, the analyzer runs as well, in the same compiler run: the same findings of
# abyss's own, and the analyzer's beside them.
run "static build full" "$abyss" build -- sh -c "rm -rf {build} && $build_static"
ok; has 'static analyzer findings: [1-9]'; has "findings of abyss's own checks: [1-9][0-9]+"
run "static findings full" static_found plain;                     is "$static_wanted"
run "static analyzer beside" "$abyss" findings --fn index_constant
has 'core\.uninitialized\.UndefReturn'; has 'abyss\.array-index'
# Nothing is analysed when the build says so, and what was found before stays.
run "static build off" "$abyss" build --no-analyze -- sh -c "rm -rf {build} && $build_static"
ok; has "findings of abyss's own checks: [1-9][0-9]+"
run "static options" "$abyss" build --analyze quick --no-analyze -- true
has "cannot be used with"
if [ -n "$riscv" ]; then
    # The same sources for the other architecture: the same findings.
    run "static build riscv" "$abyss" build -V plain@riscv64 --analyze quick -- sh -c "$build_static"
    ok; has "findings of abyss's own checks: [1-9][0-9]+"
    run "static findings riscv" static_found plain@riscv64;        is "$static_wanted"
fi

echo "$pass checks passed, $fail failed"
[ "$fail" -eq 0 ]
