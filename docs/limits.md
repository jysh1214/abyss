# Limits

What abyss does not do, or does only approximately. Most of these are also said by the
tool at the moment they matter; they are collected here so they can be read in advance.

## Toolchain

- The compiler plugin supports the LLVM release series that `abyss --supported-clang`
  lists (22.1 and 23.1 now). Against another version, including a vendor fork or a
  development snapshot, it may not compile or load; abyss tries and reports the errors.
- The project is compiled with that clang. There is no GCC support; a binary built by
  another compiler can only be indexed (`abyss index`), which gives no compiler facts.

## Runs

- `abyss run` starts one program. A script or test runner that launches several programs
  is not followed into its children.
- The same holds for a long-running program (`--for`, `--while`): a daemon that forks
  into the background is lost at the fork, and has to be started with its foreground
  option.
- Findings come only from programs abyss starts. A process that is already running, a
  service started by systemd for example, can be profiled (`prof record --pid`) but not
  checked for sanitizer reports or crashes, and a debug session cannot attach to it.
- Memory leaks are looked for only in runs of the `asan` variant of a program built for
  this machine, and only when the program ends by returning from `main` or calling
  `exit`. LeakSanitizer needs the machine's ptrace: GDB lets go of the program when the
  leak check starts, and the emulator for RISC-V cannot provide it at all.
  - What runs after that point (the rest of the exit) runs without the debugger: a
    crash there is not recorded, and the exit status reported is the one the program
    passed to `exit`.
  - The check needs its own name in the program: not with a stripped binary, and not
    with the sanitizer runtime linked as a shared library.
  - It is conservative. A pointer to the block that is still in a register or on the
    stack at exit counts as a use, so a leak can go unreported; it does not report
    memory that is still reachable.
- A crash shows where damage was noticed, not where it was done. When the program counter
  is outside every module, abyss says so instead of printing a stack; the asan variant
  usually shows the cause.
- UBSan findings get the local variables of the faulting frame for the first 20 reports
  of a run only.

## Coverage

- Coverage comes only from runs of a `cov` variant, which is compiled with counters in
  it: it is not the plain build, and its timing says nothing about the plain build.
- It is clang's source-based coverage: lines, functions and the outcomes of conditions,
  for C and C++ code compiled through `abyss build`. A library that was not built that
  way has none.
- Only the process abyss starts is followed, as for every run.
- One row per line with code is stored for every run. For a large program with many
  runs that is the biggest part of the report.
- A report written by an abyss from before coverage is read as it is; it gets the
  coverage tables the first time it is opened for writing.

## A report that was copied or moved

- A report written before abyss kept copies (`.abyss/sources/`, `.abyss/objects/`) shows
  no source text away from home, and cannot disassemble a binary that was not inside
  `.abyss`. One more `abyss build` or `abyss index` at home adds the copies.
- Source files larger than 4 MiB are not copied into the report directory. Libraries
  (`libc` and the like) are not copied either: the report has their function names, and
  the commands that disassemble look at the project's own binaries only.
- The copies are of the files as they were when last recorded (build, index or run),
  not a history: a later build replaces them.
- The copy carries the source files it names, including ones outside the project. Treat
  `.abyss` like the sources themselves when deciding where it may go.
- `config.json` in the copy still names the tools of the machine it came from. Reading
  does not use it; running or building does.

## RISC-V

- On an x86-64 host, RISC-V programs run in QEMU user mode behind its gdbstub. That stub
  cannot interrupt a running program, so a hang is recorded without a stack and
  `dbg interrupt` is unavailable. The same goes for a served program that ignores the
  stop signal.
- Sanitizer and coverage variants need compiler-rt for riscv64 in the LLVM install
  (`tools/riscv64-compiler-rt.sh`). ASan, UBSan, TSan and coverage then work under QEMU.
- On a RISC-V host: abyss itself builds for riscv64, and reading a report, disassembly,
  pseudo-C and the terminal UI were checked with that build (run under QEMU). Building,
  running under GDB and profiling with `perf` on real RISC-V hardware have not been tried.
- Cross-building for x86-64 from a RISC-V host is not supported.
- The disassembler and decompiler know what the RVA23 profile requires of a program
  (`-march=rva23u64`): RV64GC, the vector extension V with Zvbb, bit manipulation
  (Zba, Zbb, Zbs), Zicond, Zcb, Zfa, Zfhmin, the cache-block and hint extensions,
  Zawrs, Zimop and Zcmop. Not the extensions the profile leaves optional (vector
  cryptography, Zbc, Zfh, Zvfh, Zacas, Zabha) nor vendor extensions: a program that
  uses one still gets indexed, run and profiled, but those instructions appear as raw
  words in the disassembly and as `__asm` in pseudo-C, and pseudo-C does not follow the
  code behind such an instruction: it shows what other jumps reach.
- Running a riscv64 program needs an emulator that knows the extensions the program
  uses. QEMU 11 does for RVA23 with its default CPU; an older one may need a model
  named in the environment (`QEMU_CPU=max`).

## Profiles

- `perf` profiles are user-space only and use frame pointers. Frames inside stripped
  system libraries appear as `[libc.so.6]`.
- A profile taken under QEMU counts guest instructions. It is exact and repeatable, and
  says nothing about caches, pipelines or wall-clock time; import one from hardware for
  that. Its frame-pointer call chains can miss the caller of a leaf function that has no
  frame of its own.
- The GDB sampler (`--sampler gdb`) is slow and coarse; it exists for machines without
  `perf`. It takes no samples while a served program shuts down.
- `prof record --pid` needs `perf` and a process of your own user, and samples only that
  process's user-space code. A process running in an emulator cannot be sampled this
  way: `perf` would see the emulator.

## Static facts

- The static analyzer runs once per compile in the plain variant only, and roughly
  doubles the build time.
- Optimization remarks are recorded for the plain variant only, and only for compiles of
  one source into one object.
- Struct padding is not computed for C++ classes with base classes or virtual functions.
- Structs and functions defined in system headers are left out.

## Decompiler

- It is aimed at code built with debug info. Without it, the number of arguments of a
  call and whether a function returns a value are guesses, and types are only widths.
- Temporaries that hold pointers are typed `long`, so `a->data[i]` can print as
  `*(double *)(v3 + v8)`.
- About one in seven functions keeps `goto`s, mostly large ones: nine in ten functions
  of more than 300 instructions do, half of those between 101 and 300, one in ten of
  those between 31 and 100. Some of that
  is how the code was written or what the optimizer made of it, and no structure
  expresses it; the Ghidra decompiler keeps a `goto` in more functions of the same
  corpus (docs/internals.md, "Measuring the decompiler").
- Debug information that has only line tables (`-g1`, `-gline-tables-only`; the
  sanitizer runtimes are built that way) names a function and says nothing of its
  parameters or what it returns. Such a function is decompiled like one without debug
  information: arguments and return value are guesses from the code.
- Whether a function can return is judged from its code, cautiously. A function that
  never returns but contains a return instruction it never reaches is taken to return,
  and code after a call to it is shown as if it ran.
- Vector code reads as operations named after the instruction: `vpcmpeqb_256(a, b)` on
  x86-64 (SSE, AVX, AVX-512), `vadd_vv(a, b, vl)` on RISC-V. Which values go in and
  where the result goes is exact; what the operation computes is in its name and not
  modelled. Scalar floating point, x87 included (`long double`), is arithmetic.
  - x86-64: a masked operation has `_mask` or `_maskz` after its name and the mask as
    an argument, in the order of the Intel intrinsics. A 128-bit instruction of plain
    SSE keeps the upper part of a ymm register; in a function that also uses ymm or zmm
    registers it is shown as if it cleared it, as the AVX forms do.
  - x86-64: gather and scatter, instructions with a rounding mode of their own, `std`,
    and a few x87 instructions (BCD, `fsave`) are `__asm("...")`. x87 arithmetic is
    shown without the precision the control word selects. That a function returns a
    `long double` is seen when it computes one; when it only passes on what another
    function returned, debug information has to say so.
  - RISC-V: the element type is not tracked. It is in the name of the `vsetvli` that
    set it (`vsetvli_e8_m1_ta_ma(n)`), and the operations take the `vl` that returned.
    `_keep` after a name means the type setting keeps part of the destination (`tu`,
    `mu`): the first argument is the destination as it was.
  - RISC-V: a register group (LMUL above 1) is one value, named by its first register.
    A register of a group used on its own is `__vpart(v, 1)`, a group made of
    registers that were written one by one is `__vgroup(a, b)`, a field of a segment
    load is `__vfield(v, 1)`. The first register of a group used on its own is shown
    as the group. Where the type setting is not known (behind a call, or where two
    ways into a block disagree) every operand is taken to be one register, with a
    warning if the function's registers make that matter.
  - RISC-V: half-precision values are only loaded, stored and converted; they are
    shown as their 16 bits (`__half_to_float(x)`).
- Any other instruction without semantics here appears as `__asm("...")` with the
  registers it reads and writes, and a warning. Over the binaries the decompiler is
  measured on (2.0 million instructions; docs/internals.md, "Measuring the
  decompiler") that is 2 instructions.
- A condition can contain an assignment (`if (p && (c = *p) != 0)`): the statements
  between two tests of a compound condition are written inside it when that is the
  only way to avoid a `goto`.
- Its warnings say where the output is imprecise; it is never meant to be compiled.

## Terminal UI

- Disassembly and debug info are loaded on the UI thread: the first code pane of a very
  large binary blocks until that is done.
- Shift with the arrow keys has to reach the program; a terminal or multiplexer that
  takes those keys for itself leaves the preview pane without a scroll key.
