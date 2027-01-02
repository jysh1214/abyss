# How abyss works

## Pipeline

```
abyss build -- <your build>
   wrapper (cc/c++ shims)      adds flags per variant, loads the plugin, analyses each source
   clang + abyss_plugin.so     one fragment (JSON lines) per translation unit
   lld   + abyss_pass.so       one fragment per LTO link
   clang --analyze + plugin    SARIF, and the function bodies for abyss's own checks
   abyss check-bodies          the bodies  ->  findings (JSON lines)
abyss index                    ELF + DWARF + fragments + SARIF + findings + remarks  ->  report.db
abyss run / prof / dbg         GDB (MI), perf, QEMU plugin                ->  report.db
abyss fn / src / findings ...  queries                                    <-  report.db
abyss tui                      the same queries                           <-  report.db
```

- **The plugin only extracts facts** and writes them next to each object file. It never
  touches the database. That keeps the part that follows LLVM's C++ API small, and lets
  parallel and incremental builds work without coordination. A translation unit that is
  not recompiled keeps its fragment, so re-reading all fragments after an incremental
  build is correct.
- **The report has one writer at a time and many readers** (SQLite in WAL mode), so the
  terminal UI can stay open while a build or a run is being recorded.
- **Two kinds of keys.** Facts about a binary (functions, line table, samples) are keyed
  by address and belong to one binary. Facts from the compiler, the analyzer and the
  sanitizers are keyed by function name and source location, which is how they join
  across variants.
- **An unchanged binary is not re-indexed** (same build id), because runs and profile
  samples point at its functions.

`crates/abyss-db/src/schema.sql` is the schema, with comments; `schema_cov.sql` holds the
coverage tables, which schema version 2 added. `abyss schema` prints the tables of a
report. A report of version 1 is still read; a writer adds the new tables to it.

**Static analysis is a compiler run of its own.** After a source has compiled, the
wrapper runs clang on it once more with the same flags (`analyze` in
`crates/abyss-cli/src/build.rs`): with `--analyze`, which is the clang static analyzer
and writes `<key>.sarif`, or with `-fsyntax-only` for `abyss build --analyze quick`.
The plugin is loaded into that run with `ABYSS_AST_OUT` set, and then writes one thing
only: the body of every function as a tree of small JSON arrays, with the types and
declarations it refers to (`BodyWriter` in the plugin has the format). `abyss
check-bodies`, a process of its own again, reads the trees, runs the checks of
`crates/abyss-check` and writes `<key>.check.jsonl`; the bodies are deleted. Nothing
of this can cost a build: the object file exists before it begins, and each step is a
separate process whose failure ends that step and nothing else. The plugin writes the
bodies before the analyzer starts, so they are whole whatever becomes of the analyzer;
an analyzer that does not finish leaves `<key>.analyzer-stopped`, and the build names
the source.

The checks themselves are two passes over a function. `flow.rs` walks the statements
in the order they are written and keeps, for every variable it can follow, the values
it can have: a number, the range a counted loop runs through, what a condition
leaves. A report is made where a value the program takes is one it must not have.
`patterns.rs` reports what is wrong as written, whatever the values. Both are abyss's
own: written from what each defect is, with no code of cppcheck (which is under the
GPL) or of another analyzer in them. `tests/static/` has a defect for every rule and,
in `clean.c` and `clean.cc`, the near miss of each that must not be reported. To try
a check on one source without a build:

```sh
ABYSS_AST_OUT=/tmp/bodies.jsonl clang -fsyntax-only -fplugin=.../abyss_plugin.so file.c
cargo run -p abyss-check --example check -- /tmp/bodies.jsonl
```

Three things a run does besides what GDB sees:

- **Leaks (asan variant, native).** LeakSanitizer finds leaks at exit by stopping the
  program's threads with ptrace, which fails while GDB holds them. So the run has a
  breakpoint on `exit`, to note the status, and one on `__lsan::DoLeakCheck`: there GDB
  detaches and ends, the program finishes by itself, and its leak report is read from
  the sanitizer's log like every other report. `exitcode=0` keeps LeakSanitizer from
  replacing the program's exit status and from skipping its output.
- **System calls (`--syscall`).** Run directly, they are a catchpoint of GDB
  (`catch syscall`): the program stops where a call is made and where it returns, GDB
  names the call, and the arguments and the result are read from the registers
  (`crates/abyss-gdb/src/syscall.rs` has which ones, what the arguments of the common
  calls are, and the names of the errors). In an emulator that does not work: where
  QEMU reports the return it has not put the result into the register yet, and getting
  there by a single step, which GDB does on RISC-V with a breakpoint where it expects
  the program to go next, goes wrong when that depends on the result, and hangs with
  several threads. So the emulator is started with `-strace -D <file>` and the program
  is not stopped at all; GDB is only asked which calls the names and groups stand for.
  The log has the thread of each call but not of each result. `EmulatorLog` finds the
  owner from what follows: a thread cannot make its next call before the last one
  returned, so that result is among those printed in between, and where one is left
  it is that one.
- **Coverage (cov variant).** The variant is compiled with
  `-fprofile-instr-generate -fcoverage-mapping -mllvm -runtime-counter-relocation`, and
  the run sets `LLVM_PROFILE_FILE=...%c`: the counters are a memory-mapped file that
  is up to date whenever the program ends, however it ends. Afterwards `llvm-profdata`
  and `llvm-cov export` of the same LLVM turn it into counts per line (the lcov form)
  and function extents (the JSON form), which go into `cov_line`, `cov_branch` and
  `cov_function`, one set per run.

## Project directory

```
.abyss/
  config.json                 toolchain paths (abyss init)
  report.db                   the report
  shims/                      cc, c++, clang ... wrappers put first in PATH by abyss build
  variants/<variant>/fragments/  plugin output, SARIF, optimization records
  variants/<variant>/build/   the {build} directory
  variants/<variant>/links.jsonl  link steps seen in the last build
  runs/                       full output of recorded runs and profiles
  sessions/                   logs of debug sessions
  sources/                    copies of the source files the report names
  objects/<build id>          copies of project binaries that are not inside .abyss
```

`sources/` and `objects/` are what lets a copy of `.abyss` be read without the project;
see "A report that is read somewhere else" below.

Outside the project: compiled plugins are cached in `~/.cache/abyss`, and the terminal
UI's pane arrangement is in `~/.config/abyss/tui.json`.

## What a variant adds to the build

| Variant | Compile | Link |
|---|---|---|
| all | `-g -fno-omit-frame-pointer -fstack-size-section`, the plugin | `--build-id` |
| `plain` | optimization record; a second compiler run per source for the static analyzer and abyss's own checks | |
| `asan` | `-fsanitize=address,undefined,local-bounds,nullability,vptr` and the names `--check` adds, `-fno-sanitize-trap=local-bounds -fsanitize-recover=local-bounds`, `-fno-optimize-sibling-calls` | the same `-fsanitize=`; `-fsanitize-link-c++-runtime` where the C driver links C++ objects |
| `tsan` | `-fsanitize=thread` | `-fsanitize=thread` |
| `lto` | `-flto` | `-flto -fuse-ld=lld -static`, the pass plugin in lld |
| `...@riscv64` on another host | `--target=riscv64-unknown-linux-gnu --sysroot --gcc-toolchain` | the same |

The asan variant's list is made for each compiler invocation (`asan_sanitizers` in
`crates/abyss-cli/src/build.rs`), because one of its checks does not fit everywhere:

- **`vptr` is left out of a compile with `-fno-rtti`**, where clang refuses it, and of
  one with `-fPIC`. Code with the check refers to a part of the sanitizer runtime that
  clang links only into a program linked as C++. A shared library can be loaded by a
  program that is not, and that program would not link. `--check vptr` puts it into
  such code all the same.
- **A link through the C driver that names the C++ library** (`cc main.o part.o
  -lstdc++`) gets `-fsanitize-link-c++-runtime`, for the C++ objects in it. A plain C
  program must not get it: that part of the runtime needs the C++ library.
- **A check the project's own `-fno-sanitize=` names is left out**, except `address` and
  `undefined`, which are the variant.
- **`local-bounds` would end the program with an illegal instruction and no message.**
  The two flags next to it make it a report after which the program goes on, so that
  AddressSanitizer can still report what it sees of the same access.

`abyss build` hands the names given to `--check` to the wrapper in `ABYSS_CHECKS` and
records the flags of the build in `variant.flags`; the next build compares with that, and
says so when they differ, because a build system does not compile again for a flag it
cannot see. Two checks are switched on in the run, not in the build (`ASAN_CHECKS` in
`crates/abyss-gdb/src/run.rs`): the order in which global objects are initialised, and
pointer pairs, which only code compiled with `pointer-compare` or `pointer-subtract`
asks about. The reader of the reports drops one kind of leak
(`is_leak_of_the_runtime`): to print the name of a C++ type the runtime has the C++
library demangle it, that library allocates with the program's `malloc`, and the runtime
keeps the result.

## Repository layout

```
plugin/abyss_plugin.cpp   clang frontend plugin + LLVM pass (built twice: for clang, for lld)
plugin/abyss_qemu.c       QEMU TCG plugin: instruction-count sampling with call stacks
crates/abyss-db           schema, queries shared by CLI and TUI, project layout
crates/abyss-elf          ELF, symbols, PLT, DWARF -> functions, variables, types, lines
crates/abyss-index        binaries and fragments -> report rows
crates/abyss-check        abyss's own static checks, on the function bodies the plugin writes
crates/abyss-decomp       disassembler and decompiler (x86-64, RISC-V RVA23)
crates/abyss-gdb          GDB/MI driver, recorded runs, serving of long-running programs,
                          sanitizer report parser, sessions
crates/abyss-prof         perf and QEMU profile import
crates/abyss-cli          the `abyss` command
crates/abyss-tui          terminal UI
examples/demo             test program with deliberate defects
tests/daemon/srvd.c       small TCP server with deliberate defects (a stand-in daemon)
tests/static/             sources with a defect for each of abyss's own checks, and without;
                          export.sh writes their bodies for the tests of abyss-check
tests/e2e.sh              end-to-end checks over the demo and the stand-in daemon
tools/riscv64-compiler-rt.sh   add riscv64 sanitizer runtimes to an LLVM install
tools/build-portable.sh   statically linked abyss binary, base instruction set on RISC-V
tools/decomp-compare.py   measure the decompiler and compare it with the Ghidra decompiler
```

Both plugin sources are embedded in the `abyss` binary and compiled on first use: the
clang plugin with the host C++ compiler against the headers of the configured LLVM, the
QEMU plugin against the emulator's `qemu-plugin.h`.

## A report that is read somewhere else

The report names files by absolute path: the binaries it indexed and the sources they
were compiled from. `abyss-db/src/relocate.rs` makes a copied or moved `.abyss` readable
all the same, in two parts.

- **The directory carries what the views read.** `index_binary` copies a binary of the
  project that is outside `.abyss` to `.abyss/objects/<build id>`; binaries that
  `abyss build` put in `.abyss/variants/*/build` are there already. Every command that
  may add files to the report ends by copying the source files it names to
  `.abyss/sources/` (`root/<path in the project>` or `abs/<absolute path>`), only those
  that changed.
- **Recorded paths are mapped when a file is opened.** The report records the project
  root it was written under (`meta.project_root`; for an older report the location of
  its binaries tells). `Places` turns a recorded path into a file here: for a file of
  the project, its place under the root as it is now, then the kept copy; for a file
  outside, the kept copy, then the path itself. For a binary the build id decides
  whether a candidate is the one. `Places::short` shortens paths under either root, so
  the output does not depend on where the report is. The CLI (`Out`) and the TUI
  (`Short`) both go through it; nothing is written when a report is only read.

When a report is opened for writing under another root than it records, `settle`
rewrites the recorded paths to the new root once, and adds the old root to
`meta.former_roots`. From then on a path that arrives under a former root is recorded
under the current one (`Db::localize`, applied where file paths are interned and where a
finding's fingerprint is made). That matters because a binary built before the move
still names its sources by the old location in its debug info, and would otherwise
bring the old paths back with every run.

## Long-running programs

`abyss-gdb/src/serve.rs` holds the schedule of a served run (`--for`, `--while`): ready,
client command, stop signal, grace period. `Driver::step` is asked regularly by whoever
owns the program and answers wait, send the stop signal, or give up. The GDB run loops
ask it between stops; `supervise` asks it for a plain child process (`perf record`, the
emulator with its plugin).

- **Delivering the stop signal under GDB.** The signal is sent to the process, GDB
  reports it as a stop, and the program is resumed with `signal <NAME>`. A plain
  `continue` would not do for every signal: GDB keeps SIGINT from the program.
- **Under `perf record`** the program is perf's child, so the signal goes to that
  process and perf ends with it. The sampling event is chosen beforehand by profiling
  `true`, because a served program is started once.
- **In the emulator** a signal that ends the program ends the emulator with it, and GDB
  is told only that the process is gone. `Gdb::wait_stop` turns that into an
  `exited-unreported` stop, and the emulator's own exit status says which signal it was.
  No exit callback of the QEMU plugin runs then either, which is why the plugin writes
  mappings as samples need them and flushes regularly instead of writing at exit.
- **`prof record --pid`** starts `perf record -p` and stops perf, not the process, with
  SIGINT when the time is up or the command is done.

Run statuses these add: `stopped` (ended because abyss asked) and `attached` (a profile
of a process abyss did not start).

## A binary to copy to other machines

`cargo install` and `cargo build` link abyss against the C library of the machine that
builds it, so the result needs that C library version or a newer one where it runs.
`tools/build-portable.sh` builds a statically linked binary instead:

```sh
tools/build-portable.sh                                  # this machine's architecture
tools/build-portable.sh riscv64 /path/to/riscv-prefix    # RISC-V, cross-compiled
```

- **No shared libraries are needed where it runs**, only a Linux kernel for that
  architecture. SQLite is compiled in.
- **The instruction set is a property of the target, not of the optimization level**, so
  the binary is built optimized. Built without optimization it would use the same
  instructions and be about five times slower.
- **The RISC-V binary uses the base instruction set only: RV64GC.** That is what the Rust
  target `riscv64gc` means, and the bundled C code is compiled with `-march=rv64gc`. It
  runs on any Linux-capable RISC-V machine, whatever extensions that machine adds
  (vector, bit manipulation), and uses none of them.
- **The x86-64 binary uses the original x86-64 instruction set, up to SSE2**, which every
  x86-64 processor has (`-C target-cpu=x86-64`, `-march=x86-64`). It does contain a few
  AVX2 routines for searching bytes, from a library; they are chosen at run time after
  asking the processor, so they run only where they can.
- **What abyss calls at run time is still taken from the machine it runs on:** clang and
  a C++ compiler for the plugin, GDB, `perf`. Reading a report, disassembly, pseudo-C and
  the terminal UI need none of them.

This is about the abyss binary itself. The programs abyss analyses are built with
whatever `-march` their own build uses; see docs/limits.md for what the disassembler
decodes.

## LLVM versions

abyss supports the most recent three to five LLVM release series and drops older ones.
`abyss --supported-clang` prints the list; it lives in one place, `SUPPORTED_LLVM` in
`crates/abyss-cli/src/toolchain.rs`.

- **The unit is a release series** (22.1, 23.1): its patch releases share one C++ API.
- **One plugin source for all of them.** `plugin/abyss_plugin.cpp` is compiled on the
  user's machine against the LLVM they have, so nothing is shipped per version and the
  cost of a version is keeping that one file compiling and tested.
- **Differences go in one place.** When two supported versions need different code, put
  the difference in `plugin/compat.h` (create it then; embed it next to the plugin source
  in `toolchain.rs`) behind a small function or macro, say which versions each side is
  for, and keep `abyss_plugin.cpp` free of version checks. Prefer asking whether a header
  or declaration exists (`__has_include`) over comparing version numbers: a vendor fork
  or a development snapshot has a version number that does not pin its API.
- **One output format.** Every version writes the same fragment format (`"v"` in the
  first line of each fragment). A fact one version cannot provide is left out of the
  record, which the indexer stores as empty; the format is not forked per version.
- **The matrix is the proof.** `tests/matrix.sh <llvm-prefix>...` builds the plugin and
  runs the end-to-end checks against each install. A series is in the list only if the
  matrix passes for it. Keep the end-to-end assertions to facts that hold for every
  version; optimizer decisions change between releases.

What else changes with the LLVM version, and is only caught by the matrix: the text of
optimization remarks and sanitizer reports, the SARIF the analyzer writes, the shape
of the syntax tree that abyss's own checks read (the names of the conversions the
compiler inserts, for one), and the code the optimizer produces (which is what the
decompiler sees).

### Adding a version

1. `plugin/build.sh /path/to/llvm-prefix` and fix what the API changed, in `compat.h`.
   Note that clang may run with an IO sandbox that aborts on LLVM's own file functions;
   the plugin writes its output through libc for that reason. Keep it that way.
2. Run `tests/matrix.sh` with the new install and the latest patch release of every
   series already supported.
3. Add the series to `SUPPORTED_LLVM`, with the release it was tested with.
4. For RISC-V sanitizer variants, run `tools/riscv64-compiler-rt.sh` for the new install.

### Dropping a version

1. Tag the last commit that supports it, for example `last-llvm-21`, so that someone who
   cannot move has a fixed point. Nothing is fixed there afterwards.
2. Remove the series from `SUPPORTED_LLVM`.
3. Delete what `compat.h` keeps only for it.

The fragment format is versioned; the indexer refuses fragments of a format it does not
know.

## Tests

```sh
cargo test --workspace

ABYSS_CLANG=/path/to/llvm/bin/clang \
ABYSS_RISCV_TOOLCHAIN=/path/to/riscv-prefix \
tests/e2e.sh

tests/matrix.sh /path/to/llvm-22.1.6 /path/to/llvm-23.1.0     # every supported version
```

`tests/e2e.sh` copies `examples/demo` to a scratch directory, builds it in several
variants, runs it under GDB, profiles it, opens a debug session, and checks what abyss
reports. It copies the report directory elsewhere, puts the project out of reach, and
checks that the copy alone prints exactly what was printed at home. It then does the same for a long-running program: `tests/daemon/srvd.c`, a TCP
server on a port of 127.0.0.1, is served, stopped and profiled, also while already
running. `tests/syscalls/files.c` opens a file that is not there and one that is, with
one thread and with two, for the probes of system calls. The programs in `tests/checks/` have one defect for each check the asan variant
adds to AddressSanitizer and UBSan, and are built twice: as the variant is, and with
every `--check`. The sources in `tests/static/` are built with and without the clang
static analyzer, and the findings of abyss's own checks are compared with the lines
that end in `expect: RULE`, both ways. `cargo test -p abyss-check` makes the same
comparison without a compiler, on the bodies in `crates/abyss-check/tests/data/`;
`tests/static/export.sh <llvm-prefix>` writes those again after a change to the sources
or to what the plugin writes. Without `ABYSS_RISCV_TOOLCHAIN` the RISC-V checks are skipped; without `perf`
the `perf` checks are. `ABYSS=/path/to/abyss` selects the binary under test.

### Measuring the decompiler

`cargo test -p abyss-decomp` checks that pseudo-C means the right thing: the structured
statement tree is run by an interpreter and compared with what the compiled functions
return. Whether it *reads* well is measured over a corpus, and against another
decompiler:

```sh
cargo run --release -p abyss-elf --example decsurvey -- <elf>... > ours.jsonl
tools/decomp-compare.py totals ours.jsonl
tools/decomp-compare.py diff before.jsonl after.jsonl        # what a change did
tools/decomp-compare.py reference ours.jsonl ref.jsonl       # the same functions through Ghidra
tools/decomp-compare.py compare ours.jsonl ref.jsonl --worst 10
```

`decsurvey` writes one line per function: time, warnings, gotos left, and the pseudo-C.
`reference` needs radare2 with the r2ghidra plugin on PATH (Ghidra's decompiler without
Java); it is a yardstick only, nothing of it is part of abyss. `--worst` prints the
smallest functions for which the reference needs no `goto` and abyss does, with both
outputs. Those are the cases worth reading: each of the structuring steps below came
from one of them.

What the structuring does before it emits code along the dominator tree
(`abyss-decomp/src/structure.rs`):

- **Merges tests the compiler copied.** Jump threading lets a block end in its own copy
  of `x = ...; if (c)` instead of falling into the block that has it. As two tests with
  the same targets they cost a `goto`; the copy is replaced by a jump to the original.
- **Copies small shared blocks** that sit between two merge points of one dominator
  (`x = 0;` before a join other paths reach with another `x`), so that the join behind
  is the only merge point.
- **Chooses where `break` goes.** Of the ways out of a loop, a small one that only
  returns is repeated where it is used; one that a single jump reaches is written at
  that jump if it ends in returns, or if all it does afterwards is go where `break`
  goes (`found = 1; break;`); and `break` is given to the place that would otherwise
  need the most `goto`s, whether the loop dominates it or not.
- **Puts assignments into compound conditions.** `if (a) { v = f(x); if (v == 0) ...`
  with a shared else is `if (a && (v = f(x)) == 0)`; as nested ifs the shared part
  needs a `goto`.
- **Tries more than one setting.** Each of these steps helps most functions and hurts a
  few. A function that still has `goto`s is structured again with a step switched off
  or the last one switched on, and the result with the fewest `goto`s is kept. The
  assignments go into conditions only where that removes a `goto`.

Instructions beyond integer and scalar float code (`lift_x86_vec.rs`, `lift_x87.rs`,
`lift_rvv.rs`) are lifted by one rule: every register an instruction uses is a location
of the IR, so data flow stays exact even where the operation is only a name.

- **Vector registers hold values of their own width** (128, 256, 512 bits; on RISC-V as
  long as the machine's). An operand that names less than what the register holds is
  written as the low part (`__low128(v)`).
- **Mask registers k0..k7 are integers.** `kmov`, `kortest` and the mask logic are
  integer operations; a comparison into a mask register is a named operation with an
  integer result.
- **The x87 stack is eight locations for st(0)..st(7) as they stand at each
  instruction.** A push or pop moves every entry one place; after copy propagation
  what is left is the arithmetic. No stack depth has to be known, so code that
  branches with values on the stack needs nothing special.
- **RISC-V `vl` is a location.** `vsetvli` produces it and every vector operation takes
  it. The type setting (`vtype`) is followed along the control flow to know two things
  about each instruction: whether it keeps part of its destination, and how many
  registers each of its operands is.
- **Every RISC-V vector register is a location, a register group is one value.**
  Writing a group puts the value in the first register and "part k of it" in the
  others; reading a group collects its registers, and after SSA construction that
  collection is replaced by the one value wherever the registers still hold its parts
  (through phis too). What is left is the code that really mixes group sizes.
- **RISC-V vectors are arguments and results** (`rvvty.rs`, `calls.rs`). With a
  prototype the registers follow from the declared types by the rule of the calling
  convention (the lowest free registers of `v8` to `v23` that start at a multiple of
  the group size; the first mask in `v0`). Without one every such register is a
  candidate at a call, and the arguments are those the callee reads before it writes
  them (`peek.rs`); a call after which `v8` or `v0` is read returns a vector, and what
  else looked at its value looked at nothing. The symbol table says which functions
  take or return vectors at all (`Context::vector_call_at`, from
  `STO_RISCV_VARIANT_CC`); where it says nothing the code decides.
- **The two RISC-V rounding modes are locations.** `vxrm` is written before it is
  used and not kept across calls, like `vl`: every fixed-point operation takes its
  value as an operand, and the writes are not statements. `frm` outlives the function,
  so its writes stay statements; in a function that writes it, what rounds by it takes
  the value too, and a pass after simplification keeps that operand where it is a
  known mode and drops it elsewhere (`lift_rv::resolve_rounding`).
- **A place in a RISC-V frame is an offset plus a multiple of `vlenb`** (`opt::Lin`,
  `stack::promote_vectors`). Reading `vlenb` is a value that is the same everywhere,
  so the stack pointer of a frame with vectors in it stays a known place: the
  simplifier keeps it as one leaf (`Op::VStackAddr`) however many steps the code
  takes to get there (a function that saves fifteen vector registers for its caller
  moves the stack pointer fifteen times). A vector stored at such a place whole and
  loaded again becomes a location like a scalar slot, so registers saved and restored
  disappear like the scalar ones, and so do vectors kept across a call. Two places
  are told apart for every length a vector register can have. That runs after the
  scalar slots are values, because unoptimized code keeps the addresses of its
  vectors in those. Everything that knows frame offsets knows such places: debug
  variables (`Place::FrameOffsetScaled`, from `DW_OP_bregx vlenb`; and a plain
  `DW_OP_fbreg` when the frame base is a stack pointer that is some lengths down,
  which is how clang places the scalar locals of such a frame), the arguments a call
  passes in memory, the names of what stays memory (`lift::place_name`). An address
  that goes elsewhere keeps what it could reach in memory, as for plain slots, with
  one difference: a place that is stored to as whole registers is an object of its
  own, so a local array below the saved vectors does not keep those in memory. A
  scalar loaded from where a vector was saved is the vector's first element (what
  clang makes of `vmv.x.s` on a saved vector), where the vector is known to have
  elements that wide. And the size of that part of the frame, which the epilogue
  leaves in the integer return register, is not a result (`calls::analyze_rets`).
- **RISC-V vector values have types** (`rvvty::infer_types`): the instruction that
  makes a value gives it element width and group size from the type setting in force,
  the instructions that take it say the same of their operands, and what neither
  settles (a parameter, a value joined from several) takes what its uses agree on.
  Whether elements are unsigned or floating-point comes from the instructions that
  care.
- **A test that only sets flags is two named conditions**, one for ZF and one for CF
  (`ptest_zf(a, b)`), from which the branch behind it picks.

The RISC-V decoder is checked against `llvm-objdump` with everything the RVA23
profiles name switched on (what a program must have, what it may have, what a kernel
must have), word by word: every 16-bit instruction, and every encoding of the 32-bit
opcodes that selects a different instruction or operand layout
(`tests/fixtures/build.sh rvx`, 608,073 words, and `build.sh rvv` for the vector
extension and vector cryptography, 198,012 words; about 5,300 of them are checked in).
What the scalar extensions compute is checked by the differential tests on
`tests/fixtures/rva23.c` and, for the optional ones, `rva23opt.c`: each has a function
for each kind of instruction, half precision and the atomics included. How vectors
are passed, kept in the frame, rounded and typed is checked on hand-assembled
functions (`tests/rva23.rs`) and, with real debug information, by `tests/e2e.sh` on
`tests/rvv/rvv.c`.

Before that, the control-flow graph ends a block at a call to a function that cannot
return. Imported ones are known by name; for a function in the same file,
`abyss_decomp::can_return` looks at its code: one with no return, no jump through a
register and no jump to code that can return does not come back.

The decompiler has a larger corpus test that is off by default:
`crates/abyss-decomp/tests/fixtures/build.sh corpus <dir>` builds static C libraries for
both architectures, and `ABYSS_DECOMP_CORPUS=<dir> cargo test -p abyss-decomp` runs the
disassembler and decompiler over every function in them.
