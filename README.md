# abyss — Analyze Bytes & Symbols

abyss builds one report about a C or C++ program and lets an AI agent (or a person) query
it. The report combines what is normally spread over a debugger, sanitizers, a static
analyzer, a profiler, a disassembler and a decompiler:

| Facet | Where it comes from | Needs a run |
|---|---|---|
| Functions, structs, call graph as written | clang plugin (AST) | no |
| What the optimizer left: instruction counts, loops, inlining | clang plugin (LLVM IR), per translation unit and after LTO | no |
| Why something was not optimized | clang optimization remarks | no |
| Static analysis findings with their path | clang static analyzer (SARIF) | no |
| Defects that show in the source: indexes and sizes out of bounds, conditions that decide nothing, iterators that are no longer valid, and more | abyss's own checks, on what the plugin sees of each function | no |
| Memory errors, undefined behaviour, data races | ASan / UBSan / TSan builds run under GDB | yes |
| Memory leaks | LeakSanitizer, at the exit of an ASan run | yes |
| Coverage: lines, functions and branches a workload executes | clang source-based coverage, a build variant of its own | yes |
| Crashes and hangs with stack and locals | GDB | yes |
| Values at chosen points of a run (probes) | GDB | yes |
| System calls with their arguments and results | GDB; the emulator's log for emulated RISC-V | yes |
| Profiles | `perf` (native), a QEMU plugin (emulated RISC-V), or imported `perf script` text | yes |
| Disassembly and pseudo-C | built-in, x86-64 and RISC-V (RVA23) | no |

Targets: x86-64 and riscv64 Linux programs.

## Requirements

- Rust (to build abyss) and a C++ compiler (to build the plugin on first use).
- An LLVM 22.1 or 23.1 installation (`abyss --supported-clang`) that includes headers
  and `llvm-config` next to `clang`.
  The plugin is compiled against it once per LLVM version and cached under
  `~/.cache/abyss`. For the `lto` variant the installation needs `ld.lld`; for `asan`,
  `tsan` and `cov` it needs compiler-rt for the target, and for `cov` also
  `llvm-profdata` and `llvm-cov`.
- GDB for runs and debug sessions (one built with `--enable-targets=all` handles both
  architectures).
- Optional: `perf` for native profiles (`kernel.perf_event_paranoid` at most 2).
- Optional, for riscv64: a sysroot with GCC's runtime libraries, and `qemu-riscv64`
  (user mode, with plugin support and its `qemu-plugin.h`, plus glib headers) to run and
  profile RISC-V programs on an x86-64 host.
- Optional, for riscv64 sanitizer variants: compiler-rt built for riscv64. An LLVM
  install usually has it for the host only; `tools/riscv64-compiler-rt.sh` cross-builds
  it with the install's own clang and adds one directory to the install (about 20
  seconds, clang itself is not rebuilt).

`abyss doctor` checks all of this and says which feature each missing piece costs.

## Installation

```sh
cargo install --path crates/abyss-cli --locked     # installs `abyss` into ~/.cargo/bin
abyss --help
```

## Documentation

- [docs/usage.md](docs/usage.md): building a project, running workloads per variant,
  long-running programs (daemons, servers), probes, debug sessions, profiles, reading
  the report (also from a copy of `.abyss` on another machine), the terminal UI
- [docs/limits.md](docs/limits.md): what abyss does not do, or does only approximately
- [docs/internals.md](docs/internals.md): how it works, supporting another LLVM version,
  tests

## Repository layout

```
plugin/abyss_plugin.cpp   clang frontend plugin + LLVM pass (built twice: for clang, for lld)
plugin/abyss_qemu.c       QEMU TCG plugin: instruction-count sampling with call stacks
crates/abyss-db           schema, queries shared by CLI and TUI, project layout
crates/abyss-elf          ELF, symbols, PLT, DWARF -> functions, variables, types, lines
crates/abyss-index        binaries and fragments -> report rows
crates/abyss-decomp       disassembler and decompiler (x86-64, RISC-V RVA23)
crates/abyss-gdb          GDB/MI driver, recorded runs, sanitizer report parser, sessions
crates/abyss-prof         perf and QEMU profile import
crates/abyss-cli          the `abyss` command
crates/abyss-tui          terminal UI
examples/demo             test program with deliberate defects
tests/daemon/srvd.c       small TCP server with deliberate defects (a stand-in daemon)
tests/e2e.sh              end-to-end checks over the demo and the daemon, x86-64 and riscv64
tools/riscv64-compiler-rt.sh   add riscv64 sanitizer runtimes to an LLVM install
tools/decomp-compare.py   measure the decompiler and compare it with the Ghidra decompiler
```
