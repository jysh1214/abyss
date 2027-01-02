# Using abyss

`abyss --help` ends with a typical session, and every command has its own `--help`.
This page is the longer version.

## The model

One source **revision** has several build **variants**, and each variant has several
**runs**:

```
revision (git commit or label)
  variant plain          facts, remarks, static analysis, crashes, profiles
  variant asan           AddressSanitizer + UBSan findings, memory leaks
  variant tsan           ThreadSanitizer findings
  variant lto            static link + LTO: whole-program facts
  variant cov            coverage: which lines, functions and branches the runs executed
  variant plain@riscv64  the same kinds again, for another architecture
    run 1, run 2, ...    status, findings, probe values, samples
```

A variant without a target is built for the machine abyss runs on; `@riscv64` or
`@x86_64` names another one. On an x86-64 machine `plain` is the x86-64 build and
`plain@riscv64` is a cross build that runs in QEMU. On a RISC-V machine `plain` is the
RISC-V build and runs directly.

A sanitizer build is a different binary from a plain build, so addresses only mean
something inside one variant. Across variants, facts are joined by source location and
function name; `abyss fn show <function>` and `abyss src <file:line>` do that join.

Everything is stored in `.abyss/report.db` (SQLite) next to your sources. abyss finds it
the way git finds `.git`: in the current directory or the nearest ancestor. `-C <dir>`
names the project explicitly.

## Building a project

The build files do not change. Wrap the command you already use:

```sh
cd your-project
abyss init --clang /path/to/llvm/bin/clang          # once per project; see abyss --supported-clang

abyss build -- make -j8 BUILD={build}               # plain variant
abyss build -V asan -- make -j8 BUILD={build}

# CMake: configure inside `abyss build` too
abyss build -- sh -c 'cmake -S . -B {build} -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo && cmake --build {build}'
abyss build -V asan -- sh -c 'cmake -S . -B {build} -G Ninja && cmake --build {build}'
```

- For the duration of the command, `CC`, `CXX` and the first `PATH` entry point at a
  compiler wrapper. It adds the variant's flags, loads the plugin, and notes what gets
  linked so the binaries can be indexed afterwards.
- Each variant needs its own build directory. `{build}` expands to one per variant
  (`.abyss/variants/<variant>/build`).
- CMake records the compiler when it configures, so the configure step must run inside
  `abyss build`, into a fresh directory. Keep building that directory through
  `abyss build`; building it directly fails with a message that says so.
- A makefile that names the compiler (`CC = gcc`) works as it is. One that gives an
  absolute path (`CC = /usr/bin/gcc`) bypasses the wrapper; override it:
  `abyss build -- make CC=cc CXX=c++`. abyss says so when no link step came through.
- The compiles a build system runs to probe the compiler (CMake's checks, autoconf's
  `conftest`) get the variant's flags but are not recorded.
- Everything is compiled with the clang given to `abyss init`, whatever the project
  normally uses. Code that only builds with GCC has to build with clang first.
- The plain variant also analyses every source, in a compiler run of its own beside
  the one that makes the object file: the clang static analyzer and abyss's own checks
  (see [Static analysis](#static-analysis)). `--analyze quick` leaves the analyzer
  out, `--no-analyze` skips both.
- `abyss index <elf>` indexes a binary built some other way, by any toolchain. It gets
  symbols, debug info, disassembly, runs and profiles, but no compiler facts.

What each variant adds to every compile is shown by `abyss status`.

## Static analysis

A build of the plain variant also analyses every source, in two ways:

| | Finds | Costs |
|---|---|---|
| The clang static analyzer | What goes wrong along a path through a function: a null pointer used, a value used before it has one, memory leaked or used after it was freed, a division by zero | Most of the time of the analysis: it follows the paths one by one |
| abyss's own checks | What is wrong where it stands, given the values the code itself sets: the rules below | One more parse of the source, and very little after that |

```sh
abyss build -- make BUILD={build}                    # both (--analyze full, the default)
abyss build --analyze quick -- make BUILD={build}    # abyss's own checks only
abyss build --no-analyze -- make BUILD={build}       # neither (--analyze off)

abyss findings --facet static                        # what they found
abyss finding 12                                     # one of them, with what it rests on
```

Both kinds are findings of the `static` facet. The analyzer's rules have its names
(`core.NullDereference`); abyss's own begin with `abyss.`:

| Rule | Severity | Reports |
|---|---|---|
| `abyss.array-index` | warning | An index outside an array whose size its type gives: a number, a variable the code gave a value, the values a counted loop runs through, what a function of the same file always returns |
| `abyss.buffer-size` | warning | An access past the end of memory from `malloc`, `calloc` or `realloc` of a size the code gives, or through a pointer that was moved off its array; `memcpy`, `memset`, `strcpy`, `strncpy`, `snprintf`, `fgets`, `fread`, `read` and their like given more bytes than the buffer has |
| `abyss.container-index` | warning | `v[i]` or `v.at(i)` outside a `std::vector`, `std::deque`, `std::string` or `std::array` whose size is known at that point; a loop that runs while `i <= v.size()` and uses `v[i]` |
| `abyss.iterator-invalid` | warning | An iterator used again after `erase` was given it; a vector, deque or string whose size is changed inside a range-`for` over it |
| `abyss.int-overflow` | warning | Signed arithmetic on values the code gives, with a result the type cannot hold |
| `abyss.conversion-loss` | warning, note | A value the program computed, converted where nobody wrote a cast to a type too small for it. To an unsigned type, where the low bits are kept by definition, it is a note |
| `abyss.null-test-after-use` | warning | A pointer tested for null after memory was reached through it: the test is not needed, or the use before it can crash |
| `abyss.realloc-lost` | warning | `p = realloc(p, n)` where `p` is the one pointer to the block: when it fails, the block can no longer be freed |
| `abyss.scanf-width` | warning | `%s` or `%[` without a width in a `scanf`, `fscanf` or `sscanf` format |
| `abyss.duplicate-condition` | warning | The condition of an earlier branch again in an `if` ... `else if` chain |
| `abyss.condition-known` | warning, note | A condition the conditions around it have settled. One that is never true is a warning; one that is always true, and so adds nothing, is a note |
| `abyss.member-uninit` | note | A constructor that gives a member of a built-in type no value |
| `abyss.alloc-unchecked` | note | Memory used as it came from `malloc`, `calloc`, `realloc` or `strdup`, with no test for null before |
| `abyss.unsigned-compare` | note | `u < 0` or `u >= 0` where `u` is unsigned |
| `abyss.duplicate-branch` | note | An `if` whose two branches do the same |
| `abyss.same-operands` | note | One expression on both sides of `&&`, `\|\|`, `&`, `\|`, `^`, `-`, `/` or `%` |

- A warning is a defect; a note is something doubtful that may be meant.
- A finding is about a value the program does take. Where the code does not say what a
  variable holds, nothing is said about it: an index that comes from a parameter is
  not reported as "possibly out of bounds". `a[i]` in `for (i = 0; i <= 10; i++)` is
  reported for an `a` of ten elements, with the loop as what the finding rests on;
  when the loop can be left early, the message says so.
- A function defined in a header is looked at in every source that includes it and
  reported once. Code in system headers is not looked at.
- The rules about how code is written leave out what a macro expands to and what a
  template was instantiated to, which is written that way for all its uses:
  `abyss.condition-known`, `abyss.duplicate-condition`, `abyss.duplicate-branch`,
  `abyss.same-operands`, `abyss.unsigned-compare` and `abyss.conversion-loss`. A null
  test that a macro makes (`assert(p)`) is not an `abyss.null-test-after-use`.
- The checks see the program as this build compiles it, with its real types and sizes,
  for the target of the variant. Code that a `#if` leaves out is not seen.
- A build that is not analysed keeps the findings of the last one that was.

## Running a workload on a variant

A workload is a program and its arguments. Name the variant with `-V`; the program can
be the name of a binary of that variant, so the same command line works for each:

```sh
abyss bins -V asan                       # what was built for the variant

abyss run -- app --input data.bin        # plain: crashes, hangs, probes
abyss run -V asan -- app --input data.bin    # memory errors and undefined behaviour
abyss run -V tsan -- app --input data.bin    # data races
abyss run -V cov -- app --input data.bin     # what the workload executes; then: abyss cov
abyss prof record -- app --input data.bin    # where the time goes (plain)
abyss prof record -V lto -- app --input data.bin
abyss run -V plain@riscv64 -- app --input data.bin     # in the emulator

for v in plain asan tsan; do abyss run -V "$v" -- app --input data.bin; done
```

Which variant answers which question:

| Question | Variant | Command |
|---|---|---|
| Does it crash or hang, and where? | `plain` | `abyss run` |
| What value does X have at this point? | any | `abyss run --probe` |
| Is memory misused, is there undefined behaviour? | `asan` | `abyss run -V asan` |
| Does it leak memory? | `asan` | `abyss run -V asan` (a run that exits) |
| Is there a data race? | `tsan` | `abyss run -V tsan` |
| Which code did the workload never reach? | `cov` | `abyss run -V cov`, then `abyss cov` |
| Where does the time go? | `plain` (or `lto`) | `abyss prof record` |
| The same, on RISC-V | `...@riscv64` | same commands with `-V ...@riscv64` |

Details that matter for real workloads:

- **Program name.** `app` is looked up among the variant's binaries. If two binaries of
  a variant share a name, give enough of the path to tell them apart (`tools/app`). A
  path to an indexed binary selects that binary's variant by itself.
- **Symbolic links.** A program given as a path through a symbolic link is started by
  that path, so it sees the name and location you used; abyss recognises the binary by
  the file the link points to.
- **Working directory.** The program runs in the directory you call abyss from, so
  relative input paths mean what they usually mean. Outside the project tree, add
  `-C <project>`.
- **Time limit.** A run that takes longer than `--timeout` seconds (default 60) is
  stopped and recorded as a hang. Raise it for long workloads: `--timeout 3600`.
  Sanitizer builds are several times slower than plain ones. A program that is meant to
  keep running is a different case: see the next section.
- **Input and environment.** `--stdin <file>` feeds standard input; `--env NAME=value`
  sets a variable for the program (repeatable).
- **One program per run.** `abyss run` starts one program under GDB. A workload that is
  a script or a test runner launching several programs is not followed into its
  children; run the programs it launches one at a time.
- **Leaks.** A run of the `asan` variant is checked for memory leaks when the program
  exits (returns from `main` or calls `exit`). Each place that allocated memory which
  was never freed is a finding (`abyss findings --facet leak`) with the stack of the
  allocation; memory that only a leaked block still pointed to is listed as an indirect
  leak. The program's exit status and output are its own. Not for a program that runs
  in the emulator, and not for a run that ends in a crash or is killed.

Every run is kept. `abyss runs` lists them, `abyss runs show <id>` shows one (output,
findings, probes, loaded libraries), and `abyss findings` merges what all variants and
runs found: the same defect reported by several of them is one row.

## What the asan variant checks

The variant is AddressSanitizer with UBSan's `undefined` checks and the leak check at
exit. Every build of it also has these:

| Check | Reports |
|---|---|
| `local-bounds` | An access outside an object whose size the compiler knows, also one that lands inside the object next to it, where AddressSanitizer sees nothing wrong |
| `nullability` | A null pointer where the code says `_Nonnull` |
| `vptr` | A C++ object used as a type it is not, a wrong downcast for example |
| order of initialisation | A global object of another source file used before its initialiser has run |

Further checks are there for the asking. They are not on by themselves because they
also report code that is correct, or because they change what the program does:

```sh
abyss build -V asan --check pointer-compare,pointer-subtract -- make BUILD={build}
```

| `--check` | Reports | Why it has to be asked for |
|---|---|---|
| `vptr` | The type check of C++ objects, also in code built for a shared library (`-fPIC`) | A program that loads such a library has to be linked as a C++ program |
| `pointer-compare`, `pointer-subtract` | Comparing or subtracting two pointers that point into different objects | "Does this pointer point into my buffer?" is written that way |
| `float-divide-by-zero` | A floating-point division by zero | Some code means to get infinity |
| `unsigned-integer-overflow` | Unsigned arithmetic that wraps around | Hashes and checksums wrap on purpose |
| `implicit-conversion` | A conversion nobody wrote that loses bits or changes the sign | Common in code that is correct |
| `auto-var-init` | Nothing by itself: local variables that are not initialised get a fixed pattern, so that a pointer or an index among them fails instead of working by chance | It changes what the program does |

- `--check` can be repeated or given a comma-separated list, and holds for that build.
  `abyss status` shows the flags of each variant's last build.
- A build system does not see that the flags behind the compiler wrapper changed: what
  it does not compile again keeps the old ones, and abyss says so. `abyss clean -V asan`
  and a new build apply them to everything.
- A check that the project's own flags switch off (`-fno-sanitize=vptr`) stays off.
- One run can be told otherwise through the sanitizer's own options, which come after
  the ones abyss sets:
  `abyss run -V asan --env ASAN_OPTIONS=check_initialization_order=0 -- app`.

## Long-running programs (daemons, servers)

A program that does not end by itself is started, used for a while, and then asked to
stop. Saying how long "a while" is turns a run into that kind of run:

```sh
abyss run -V asan --for 30 -- mydaemon --foreground        # serve for 30 seconds
abyss run -V asan --ready-port 8080 --while './load-test.sh' -- myserver -p 8080
                                                            # serve while the command runs
abyss prof record --ready-port 8080 --while './load-test.sh' -- myserver -p 8080
```

What abyss does, in order:

1. It starts the program, under GDB or the profiler as for any other run.
2. It waits until the program is ready: until something accepts a connection on
   `--ready-port` of 127.0.0.1, or otherwise for one second (`--ready-after`).
3. With `--while`, it runs the command through `sh -c` in the current directory. The
   command finds the program's process id in `ABYSS_PID`.
4. When the command ends, or after `--for` seconds, it sends the program SIGTERM
   (`--stop-signal` names another) and gives it 10 seconds to end (`--stop-grace`).

How the run is recorded:

| What happened | Status | Also recorded |
|---|---|---|
| The program ended after the stop signal | `stopped` | its exit status, or that the signal itself ended it |
| A sanitizer or a crash ended it while it served | `sanitizer`, `signaled` | the finding; the command is stopped |
| It was still there after the grace period | `timeout` | a `hang` finding (`stop-timeout`) with its stack |
| It ended by itself | `exited` | its exit status |

Sanitizer reports that do not end the program (UBSan, TSan) are collected when it
stops, as in any run, and probes work while it serves.

- **Foreground.** abyss follows the one process it starts. A daemon that puts itself in
  the background has to be started with its foreground option (`-F`, `--foreground`,
  `--nodaemon`, whatever it calls it); otherwise abyss sees that process exit at once,
  and says so.
- **Limits.** With `--while`, `--for` is the most the command may take; without `--for`,
  `--timeout` is. A command that is cut short is reported as such.
- **The command's output** is kept next to the program's (`client.stdout` and
  `client.stderr` in the run's directory) and its last lines are printed.
- **The readiness check** opens one connection to the port and closes it. The port has
  to be closed before the program starts; abyss refuses to go on if something already
  listens there.

A process that is already running can be profiled where it is, and is left running:

```sh
abyss prof record --pid 4242 --for 30                # default: 10 seconds
abyss prof record --pid 4242 --while './load-test.sh'
```

The program file of the process is looked up in the report and indexed first if it is
not there, so this works for a binary from `abyss build` and for any other binary with
symbols. It needs `perf`, and a process that belongs to you.

For interactive work, a debug session suits a daemon as it is: `abyss dbg start --
mydaemon --foreground`, `abyss dbg break handle_request`, `abyss dbg continue`, use the
daemon from another shell, then `abyss dbg wait` shows where it stopped.

## Probes instead of stepping

A probe records expressions every time a location is reached, and the run continues:

```sh
abyss run --probe 'vec_push: v->len, v->cap if v->len == v->cap' -- app
abyss run --probe 'parser.c:120: token, depth' --max-hits 1000 -- app
abyss probe <id>                         # all recorded hits as a table
```

The location is `file:line` or a function; the expressions are in the program's
language; `if` adds a condition. That is one command for what would be a
break/print/continue loop in a debugger.

A probe can also record the system calls of the program: what it asked of the kernel,
with what arguments, and what it got back.

```sh
abyss run --syscall openat -- app --input data.bin         # which files, and which were not there
abyss run --syscall group:network --syscall write -- app   # two probes in one run
abyss run --syscall all --max-hits 2000 -- app
```

```
[probe 3 at syscall openat]
  4 hits
  seq  call                                                result
    1  openat(AT_FDCWD, "/etc/ld.so.cache", 0x80000, 0)    3
    2  openat(AT_FDCWD, "/usr/lib/libc.so.6", 0x80000, 0)  3
    3  openat(AT_FDCWD, "/etc/app.conf", 0, 0)             -1 ENOENT
    4  openat(AT_FDCWD, "data.bin", 0, 0)                  3
```

- The names are the kernel's, not the C library's: `open` in the source is `openat`
  here, and on RISC-V there is no other. A group stands for all its calls:
  `group:file`, and `descriptor`, `network`, `process`, `memory`, `signal`, `ipc`.
  `all` is every call. Which names exist, GDB says: a name it does not know is
  reported and the probe is not placed.
- The calls are those of the whole process from its first instruction, so the dynamic
  loader finding the libraries comes first.
- A path is shown as the string, flags as a number, a structure as its address. An
  error is `-1` and its name. A call the program was still in when the run ended was
  `not seen to return`.
- It is a probe like the others: `--max-hits` bounds it, after which the program runs
  on undisturbed, and `abyss probe <id>` lists the calls with the thread of each.
- A program in the emulator (`-V ...@riscv64`) is not stopped for this. Its calls come
  from the emulator's own log and read as the emulator writes them:
  `openat(AT_FDCWD,"/etc/app.conf",O_RDONLY)`.

## Debug sessions

When stepping is what you need, `abyss dbg` keeps a GDB session alive between commands:

```sh
abyss dbg start -V asan -- app --input data.bin     # stops at main
abyss dbg break parser.c:120 if depth > 3
abyss dbg continue
abyss dbg print *node
abyss dbg bt
abyss dbg next
abyss dbg stop
```

Each command prints where the program is now, the source line and the locals.
`abyss dbg help` lists the commands; `abyss dbg list` shows live sessions.

## Coverage

Coverage has a variant of its own, built to count what runs. Every run of that variant
adds its counts to the report:

```sh
abyss build -V cov -- make BUILD={build}
abyss run -V cov -- app --input a.bin
abyss run -V cov -- app --input b.bin
abyss cov                            # source files, most lines never run first
abyss cov fn --missed                # functions no run entered
abyss cov fn --grep parse            # calls, lines and lines never run per function
abyss cov lines <function>           # the function line by line, with counts
abyss cov lines parser.c:120 --missed    # what did not run, from line 120 on
abyss cov --run 7                    # one run instead of all of them together
```

`abyss cov lines` lists the lines that have code: how often each ran, and for a line
with a condition how many of its outcomes were taken (`1/2`: the condition was only ever
true, or only ever false). A line that is not listed has no code of its own. Taken
together, a line counts as run when any run ran it.

The counts are written while the program runs, so a run that crashes, times out or is
stopped with a signal still contributes what it executed up to then. `abyss fn show`
and `abyss src <file:line>` show coverage next to everything else, whichever variant
you are looking at. `-V cov@riscv64` is the same for a RISC-V build.

The test suite of a project is the usual workload: run each test program once.

```sh
for t in test_parse test_eval test_io; do abyss run -V cov -- "$t"; done
abyss cov fn --missed
```

## Profiles

```sh
abyss prof record -- app --input data.bin
abyss prof top                       # functions by self and total time
abyss prof top --inlined             # credit inlined code to the function it was written in
abyss prof lines <function>          # self samples by source line
abyss prof callers <function>        # and: callees
abyss dis <function>                 # disassembly with samples per instruction
abyss prof diff <run> <run>          # what changed between two profiles
```

Native programs are sampled with `perf`. A RISC-V program under the emulator is sampled
by a QEMU plugin every N guest instructions (`--period`), which is exact and repeatable
but measures instructions, not time. A profile recorded on real hardware can be imported:

```sh
# on the target
perf record -g --user-callchains -- ./app --input data.bin
perf script --no-inline --show-mmap-events -F pid,tid,period,event,ip,dso --ns > perf-script.txt
# here
abyss prof import perf-script.txt app -V plain@riscv64
```

## Reading the report

Every listing is bounded (`--limit`, `--offset`) and says how many rows it left out.
`--json` prints JSON.

| Command | Shows |
|---|---|
| `status`, `bins` | what has been built and recorded |
| `fn list [--sort size\|cx\|frame\|findings\|hot] [--grep s] [--all]` | functions worth a look |
| `fn show <fn>` | everything known about one function |
| `src <file:line>` | everything known about one source line, across variants |
| `what <0xaddr>` | function, line and inlined-from chain of an address |
| `findings [--facet f] [--fn f] [--file f]`, `finding <id>` | defects from every source, with stacks and locals, or with the lines a static finding rests on |
| `cov`, `cov fn [--missed]`, `cov lines <fn or file> [--missed]` | what the runs of the cov variant executed |
| `remarks [--fn f] [--kind missed] [--pass p]` | what the optimizer did, and what it could not do and why |
| `records`, `record <name>`, `globals` | struct layouts and padding, globals |
| `calls <fn> [--callers] [--source ast\|ir-compile\|ir-lto]` | call graph before and after optimization |
| `dis <fn>`, `dec <fn>`, `cfg <fn>` | disassembly, pseudo-C, basic blocks |
| `runs`, `runs show <id>`, `probe <id>` | recorded runs |
| `query "<SQL>"`, `schema` | the SQLite report itself |

## Reading a report somewhere else

The `.abyss` directory is the report, and it can be copied: to another directory, to
another machine, to a machine of another architecture.

```sh
scp -r build-host:/work/app/.abyss ./app-report/     # then, here:
abyss -C app-report status
abyss -C app-report dis parse_header
abyss -C app-report tui
```

Everything that reads the report works from the copy alone and prints what it prints at
home: listings, findings with their stacks, profiles, disassembly with source lines,
pseudo-C, the terminal UI. The machine that reads needs `abyss` and nothing else: no
clang, no GDB, not the project's sources.

- **What travels with it.** Besides the report itself: the binaries `abyss build` put in
  `.abyss`, a copy of every other binary of the project that was indexed
  (`.abyss/objects/`), and a copy of every source file the report names that existed
  when it was recorded (`.abyss/sources/`, files up to 4 MiB). That includes files
  outside the project that the binaries name in their debug info, such as system
  headers and, for a sanitizer build, the sources of the sanitizer runtime if they are
  on the build machine.
- **Copy it when no abyss command is writing to it**, and take the whole directory.
- **Paths** are shown relative to the project, as at home, wherever the copy is.
- **The project with its sources can be moved or copied as well.** The sources next to
  the report are then the ones shown. The first command that writes to the report in
  its new place (`build`, `index`, `run`, `prof record`) makes the report belong there
  and says so; what is found afterwards, also by binaries built before the move, is
  recorded under the new location, so a defect found before and after is one finding.
- **A report written by an earlier abyss** has no such copies. Its binaries inside
  `.abyss` are still found after a move, but a binary elsewhere and the source text are
  not. Running `abyss build` (or `abyss index` for a binary indexed by hand) once more
  at home adds them.
- **To run or build on the other machine**, that machine needs its own setup
  (`abyss init --clang ...`): `config.json` names tools by their paths on the machine
  the report came from.

## The terminal UI

`abyss tui` shows the same report to a person and re-reads it every couple of seconds,
so it can sit in a pane next to an agent that is building and running things.

- `1`-`5` or `Tab`: Functions, Findings, Runs, Remarks, Structs. `Enter` opens, `Esc`
  goes back, `/` filters, `v` cycles variants, `?` lists every key, `q` quits.
- Moving and scrolling use the arrow keys with PgUp, PgDn, Home and End.
  Shift-↑/↓ scrolls the preview beside a list. Letters are commands only.
- A function shows two of its four panes at a time (one on a narrow terminal): Facts,
  Source, Disassembly, Pseudo-C. `f` `s` `d` `p` or `Tab` choose; the cursor in one code
  pane marks the matching lines in the other.
- `<` and `>` move the focused pane left or right, so any two can sit next to each
  other. The arrangement is remembered in `~/.config/abyss/tui.json` (or under
  `$XDG_CONFIG_HOME`); `=` restores the default order.
- `abyss tui --dump [--keys "2 enter"] [--size 120x40]` prints one frame as text: what
  the person sees, for an agent or a test.
