# How abyss works

## Pipeline

```
abyss build -- <your build>
   wrapper (cc/c++ shims)      adds flags per variant, loads the plugin, runs the analyzer
   clang + abyss_plugin.so     one fragment (JSON lines) per translation unit
   lld   + abyss_pass.so       one fragment per LTO link
abyss index                    ELF + DWARF + fragments + SARIF + remarks  ->  report.db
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

`crates/abyss-db/src/schema.sql` is the schema, with comments. `abyss schema` prints the
tables of a report.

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
```

Outside the project: compiled plugins are cached in `~/.cache/abyss`, and the terminal
UI's pane arrangement is in `~/.config/abyss/tui.json`.

## What a variant adds to the build

| Variant | Compile | Link |
|---|---|---|
| all | `-g -fno-omit-frame-pointer -fstack-size-section`, the plugin | `--build-id` |
| `plain` | optimization record; static analyzer as a second pass | |
| `asan` | `-fsanitize=address,undefined -fno-optimize-sibling-calls` | `-fsanitize=address,undefined` |
| `tsan` | `-fsanitize=thread` | `-fsanitize=thread` |
| `lto` | `-flto` | `-flto -fuse-ld=lld -static`, the pass plugin in lld |
| `...@riscv64` on another host | `--target=riscv64-unknown-linux-gnu --sysroot --gcc-toolchain` | the same |

## Repository layout

```
plugin/abyss_plugin.cpp   clang frontend plugin + LLVM pass (built twice: for clang, for lld)
plugin/abyss_qemu.c       QEMU TCG plugin: instruction-count sampling with call stacks
crates/abyss-db           schema, queries shared by CLI and TUI, project layout
crates/abyss-elf          ELF, symbols, PLT, DWARF -> functions, variables, types, lines
crates/abyss-index        binaries and fragments -> report rows
crates/abyss-decomp       disassembler and decompiler (x86-64, RV64GC)
crates/abyss-gdb          GDB/MI driver, recorded runs, sanitizer report parser, sessions
crates/abyss-prof         perf and QEMU profile import
crates/abyss-cli          the `abyss` command
crates/abyss-tui          terminal UI
examples/demo             test program with deliberate defects
tests/e2e.sh              end-to-end checks over the demo
tools/riscv64-compiler-rt.sh   add riscv64 sanitizer runtimes to an LLVM install
```

Both plugin sources are embedded in the `abyss` binary and compiled on first use: the
clang plugin with the host C++ compiler against the headers of the configured LLVM, the
QEMU plugin against the emulator's `qemu-plugin.h`.

## Supporting another LLVM version

`plugin/abyss_plugin.cpp` is the only code that follows LLVM's C++ API.

1. Build it against the new install: `plugin/build.sh /path/to/llvm-prefix`. Fix what
   the API changed.
2. Note that clang may run with an IO sandbox that aborts on LLVM's own file functions;
   the plugin writes its output through libc for that reason. Keep it that way.
3. Add the release series to `SUPPORTED_LLVM` in `crates/abyss-cli/src/toolchain.rs`.
   That one list feeds `abyss --supported-clang`, `abyss --version` and `abyss doctor`.
4. Run `tests/e2e.sh` with `ABYSS_CLANG` pointing at the new clang.
5. For RISC-V sanitizer variants, run `tools/riscv64-compiler-rt.sh` for the new install.

The fragment format is versioned (`"v"` in each fragment's first line); the indexer
refuses fragments of a format it does not know.

## Tests

```sh
cargo test --workspace

ABYSS_CLANG=/path/to/llvm-23.1/bin/clang \
ABYSS_RISCV_TOOLCHAIN=/path/to/riscv-prefix \
tests/e2e.sh
```

`tests/e2e.sh` copies `examples/demo` to a scratch directory, builds it in several
variants, runs it under GDB, profiles it, opens a debug session, and checks what abyss
reports. Without `ABYSS_RISCV_TOOLCHAIN` the RISC-V checks are skipped; without `perf`
the `perf` checks are. `ABYSS=/path/to/abyss` selects the binary under test.

The decompiler has a larger corpus test that is off by default:
`crates/abyss-decomp/tests/fixtures/build.sh corpus <dir>` builds static C libraries for
both architectures, and `ABYSS_DECOMP_CORPUS=<dir> cargo test -p abyss-decomp` runs the
disassembler and decompiler over every function in them.
