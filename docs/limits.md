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

## System calls

- Run directly, the program is stopped twice for every call that is recorded, where it
  is made and where it returns. A program that makes very many is slow until the probe
  has its `--max-hits`; from then on it is not stopped.
- abyss knows what the arguments of about 150 common calls are. Any other call is shown
  with the six argument registers as numbers, whatever it takes. What an argument
  points to is shown only where it is a path.
- In the emulator the calls come from its log (`qemu -strace`), which names the thread
  of a call but not of a result. With several threads abyss works out whose a result
  is from what each thread does next; where the log leaves that open the result is
  `?`. It is never a guess.
- The emulator logs every call of the program, recorded or not. A program that makes
  millions runs slower for it, and the log is that long while the run lasts; it is
  removed afterwards.
- As with everything a run records, only the process abyss starts is looked at.

## Checks of the asan variant

- The type check of C++ objects (`vptr`) is left out of code compiled with `-fno-rtti`,
  where clang refuses it, and of code compiled for a shared library (`-fPIC`): the check
  needs a part of the sanitizer runtime that only a program linked as C++ has, and a
  library can be loaded by a program that is not. `--check vptr` puts it into
  shared-library code as well. A program that loads such a library then has to be linked
  by the C++ driver, or name the C++ library on its link line (`-lstdc++`); another one
  does not link.
- `local-bounds` knows the size of an object only where the compiler does: a local
  array, a global, memory from `malloc` in the same function. Through a pointer that
  came from elsewhere it checks nothing; that is AddressSanitizer's part. A defect both
  of them see is two findings.
- A global object used before it is initialised ends the run there, before `main`:
  AddressSanitizer stops at its first report. To run past it:
  `--env ASAN_OPTIONS=check_initialization_order=0`.
- The checks a build has to be asked for report correct code too: a pointer compared
  with the bounds of a buffer it does not point into, arithmetic that wraps on purpose.
  Their findings say what happened, not that it is wrong.
- `auto-var-init` reports nothing. It makes a program with an uninitialised pointer or
  index fail where it would have worked by chance; a number that was never set is only
  a different number.
- Checks go into what is compiled, not into what is already built: after a change of
  `--check`, or of abyss itself, what the build system does not compile again keeps
  the flags it was built with.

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
- Probes and debug sessions stop the program through that stub, and it does not hold a
  program with several threads still the way a debugger on the machine does. A probe
  that more than one thread reaches has ended such runs in a crash or not at all: every
  one of twelve runs of a program whose two threads passed the probe three times each,
  one of twelve when each thread passed it once. System calls are not recorded that
  way, for this reason, and are not affected.
- Sanitizer and coverage variants need compiler-rt for riscv64 in the LLVM install
  (`tools/riscv64-compiler-rt.sh`). ASan, UBSan, TSan and coverage then work under QEMU.
- On a RISC-V host: abyss itself builds for riscv64, and reading a report, disassembly,
  pseudo-C and the terminal UI were checked with that build (run under QEMU). Building,
  running under GDB and profiling with `perf` on real RISC-V hardware have not been tried.
- Cross-building for x86-64 from a RISC-V host is not supported.
- The disassembler and decompiler know the instructions of the RVA23 profiles:
  - what a program must have (`-march=rva23u64`): RV64GC, the vector extension V with
    Zvbb, bit manipulation (Zba, Zbb, Zbs), Zicond, Zcb, Zfa, Zfhmin, the cache-block
    and hint extensions, Zawrs, Zimop and Zcmop;
  - what it may have: vector cryptography (Zvkng, Zvksg), carry-less multiplication
    (Zvbc, Zbc), half precision arithmetic (Zfh, Zvfh), the other sixteen-bit float
    format (Zfbfmin, Zvfbfmin, Zvfbfwma), atomics on bytes and halfwords and
    compare-and-swap (Zabha, Zacas), landing pads and the shadow stack (Zicfilp,
    Zicfiss);
  - what a kernel or hypervisor must have on top (`rva23s64`): the privileged
    instructions, the hypervisor's (H) and Svinval.

  Not vendor extensions, nor standard extensions that no RVA23 profile names (Q, the
  scalar cryptography of Zk, Zcmp): a program that uses one still gets indexed, run and
  profiled, but those instructions appear as raw words in the disassembly and as
  `__asm` in pseudo-C, and pseudo-C does not follow the code behind such an
  instruction: it shows what other jumps reach.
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

## Static analysis

- Sources are analysed in the plain variant only, each in a compiler run beside its
  compile. The clang static analyzer takes most of that time (SQLite, one file of
  277,000 lines: about 170 s, where the compile takes 10 s). abyss's own checks cost
  one more parse of the source, and then little: 1 s more for SQLite, but 8 s on top
  of 14 s for a C++ source that includes much of LLVM, where parsing the headers is
  most of the work. `--analyze quick` runs only those.
- The analyzer can stop on a source before it is done: an assertion inside the
  compiler, for one. That source then has no findings of the analyzer, and the build
  says which it is ("the static analyzer did not finish on ..."). abyss's own checks
  of that source are made all the same.
- abyss's own checks are not a port of another tool. They are the checks of the table
  in [usage.md](usage.md#static-analysis), which is short next to what a tool such as
  cppcheck has. There is nothing yet about variables or values that are never used,
  unreachable code, shifts, floating point, file handles, the printf family, how a
  class is designed (a copy constructor for a class that owns memory, a virtual
  destructor), exceptions, locks, or portability to another word size.
- They do not look for what the clang static analyzer reports: a null pointer used, an
  uninitialised value, a leak, a use after `free`, a double `free`, a division by
  zero. `--analyze quick` therefore finds none of those.
- One function at a time. The only thing known of another function is the number it
  returns, when it is defined in the same source and returns the same number always.
  An index that is passed in, or a buffer that is, is unknown.
- Only local variables and parameters of integer and pointer type are followed, and
  only while every mention of them is a read or an assignment: one whose address is
  taken, or that a lambda may capture, is unknown from the start. Members of structs,
  globals and the contents of arrays are not followed. Of the C++ library, the size
  of a local `std::vector`, `std::deque` or `std::string` is followed while nothing
  could change it unseen.
- A loop is followed when it counts: a variable that starts at a known value, changes
  by a fixed step in one place, and is compared with a known bound. Every other loop
  makes what it assigns unknown, in it and after it. A `switch` does the same, and a
  label makes everything unknown, because a `goto` can arrive there from anywhere.
- Unsigned arithmetic that wraps around is not reported: it is defined, and meant
  more often than not.
- `abyss.alloc-unchecked` knows `malloc`, `calloc`, `realloc`, `aligned_alloc`,
  `strdup` and `strndup`. A project's own allocator is taken to return memory.
- A lambda is a function of its own. Inside it, the variables of the function around
  it are unknown; and in a function that has a lambda in it no variable is followed,
  because the lambda may change any of them.
- Code nested more than 400 levels deep is left out of what is checked.
- Measured on the ITC benchmark (Toyota ITC's static analysis benchmark for C; 602
  lines marked as defects, 613 marked as having none), counting a defect as found when
  something is reported on its line: the analyzer and abyss's own checks together
  report 309 of the 602, the analyzer alone 143, abyss's own checks alone 176.
  cppcheck 2.23 with every check enabled reports 260, and 287 together with the
  analyzer. On the 613 lines without a defect, abyss's own checks report 14, all of
  them `abyss.alloc-unchecked` on a `malloc` that the benchmark does not test;
  the analyzer reports 36 and cppcheck 70. What the benchmark has and nothing here
  looks for: concurrency, dead code, floating point, unused values, function
  pointers called with the wrong arguments.

## Static facts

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
  - RISC-V: a vector value has the type the instructions that make it and take it
    give it, spelled as in `<riscv_vector.h>` (`vint32m1_t`, `vbool8_t`); the type
    setting is also in the name of the `vsetvli` that made the `vl` an operation
    takes (`vsetvli_e8_m1_ta_ma(n)`). That elements are unsigned or floating-point
    is known from the instructions that care (`vmaxu`, `vfadd`) and from the declared
    types of the functions a value is passed to or returned from; elements that
    nothing says it of (a vector that is only loaded and stored) are shown as signed
    integers. A value that is only moved as whole registers, or made where the type
    setting is not known, is a `__vec`. `_keep` after a name means the type setting
    keeps part of the destination (`tu`, `mu`): the first argument is the destination
    as it was. Where that is what a call left, or nothing the function put there, the
    operation is shown without it.
  - RISC-V: what an operation rounds by is an operand in front of `vl`, by name:
    the fixed-point mode always (`vaaddu_vv(a, b, rnu, vl)`), the floating-point mode
    where the function itself sets it to a constant (`vfadd_vv_rm(a, b, rtz, vl)`).
    A scalar instruction that names a rounding mode of its own is a named operation
    (`__fadd_rtz(a, b)`). A mode set through a library call (`fesetround`) is not
    followed: what runs after it is shown as arithmetic, as everywhere.
  - RISC-V: vectors are arguments and results where the calling convention puts them
    (`v8` to `v23`, the first mask in `v0`). With debug information that follows the
    declared types. Without it a function takes what it reads of those registers
    before it writes them (`varg0` for `v8`, `vmask` for `v0`), unless the symbol
    table says it takes none; a call passes what the callee reads that way, and
    whether a function returns a vector is a guess like whether it returns anything.
    A vector passed by reference for want of registers is shown as its address.
  - RISC-V: a vector saved in the frame and loaded again is one value, where it is
    saved as whole registers or as all the elements of a type (the part of a frame
    whose size is a multiple of `vlenb`, the length of a vector register), and so is
    a scalar in or below that part. What stays memory there is named by its place:
    `var_48_1v` is one length of a vector register below `var_48`. A place whose
    address goes anywhere else stays memory, and with it what a pointer made from
    that address could reach: the variable debug information has there, or, without
    one, every scalar from there up to the next register saved for the caller. The
    vectors above it are values all the same, since no array contains something as
    long as a vector register; a vector whose own address goes elsewhere (one passed
    by reference) stays memory.
  - RISC-V: a register group (LMUL above 1) is one value, named by its first register.
    A register of a group used on its own is `__vpart(v, 1)`, a group made of
    registers that were written one by one is `__vgroup(a, b)`, a field of a segment
    load or of a tuple is `__vfield(v, 1)`. The first register of a group used on its
    own is shown as the group. Where the type setting is not known (behind a call,
    where two ways into a block disagree, after a `vsetvl` whose register is neither
    a constant nor a setting read back earlier in the block) every operand is taken
    to be one register, with a warning if the function's registers make that matter.
  - RISC-V: half precision is a float type (`_Float16`), and so is the other
    sixteen-bit format (`__bf16`), which is told from it by the conversions applied
    to it. The atomic instructions are named operations with the address first
    (`__amocas_w(p, expected, new)`); their ordering bits are not shown.
  - RISC-V: the return address pushed on the shadow stack on the way in and checked
    on the way out (Zicfiss) is not shown, like the copy saved in the frame; landing
    pads are in the disassembly only.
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
