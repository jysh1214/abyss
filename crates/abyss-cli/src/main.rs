//! abyss: Analyze Bytes & Symbols.

mod build;
mod code;
mod cov;
mod dbg;
mod out;
mod prof;
mod run;
mod show;
mod toolchain;

use abyss_db::project::{Config, Project};
use anyhow::{bail, Result};
use clap::{Args, Parser, Subcommand};
use out::Out;
use show::Sel;
use std::path::PathBuf;

const ABOUT: &str = "abyss: Analyze Bytes & Symbols. One report for a program across build variants \
(plain, asan, tsan, lto, cov; x86-64 and riscv64): compiler facts, static analysis, sanitizer, leak and \
crash findings from runs under GDB, coverage, profiles, disassembly and pseudo-C.";

const BUILD_HELP: &str = "The project's build files do not change: for the duration of the command, CC, CXX and the
first PATH entry point at a compiler wrapper that adds the variant's flags.

  abyss build -- make -j8 BUILD={build}
  abyss build -V asan -- sh -c 'cmake -S . -B {build} -G Ninja && cmake --build {build}'

- Build each variant into its own directory; {build} is one per variant, under .abyss/.
- CMake records the compiler when it configures: configure inside `abyss build` too, into
  a fresh directory, and keep building that directory through `abyss build`.
- A makefile that sets the compiler to an absolute path bypasses the wrapper. Override it:
  abyss build -- make CC=cc CXX=c++
- Everything is compiled with the clang given to `abyss init`, whatever the project
  normally uses.
- The plain variant also analyses every source, in a compiler run beside its compile:
    --analyze full    the clang static analyzer and abyss's own checks (the default)
    --analyze quick   abyss's own checks only: one more parse of each source
    --analyze off     neither; --no-analyze is the same
  What they find is listed by `abyss findings --facet static`.
- The asan variant is AddressSanitizer and UBSan's `undefined` checks, and also: an
  access outside an object that lands in the one next to it (local-bounds), null where
  the code says _Nonnull (nullability), a C++ object used as a type it is not (vptr;
  not in code built with -fPIC or -fno-rtti), and global objects used before they are
  initialised.
- --check adds checks to the asan variant that also report correct code, or that change
  what the program does. Repeat it, or give a comma-separated list:
    vptr                       the type check of C++ objects, also in code built with -fPIC
    pointer-compare            comparing two pointers that point into different objects
    pointer-subtract           subtracting two pointers that point into different objects
    float-divide-by-zero       a floating-point division by zero
    unsigned-integer-overflow  unsigned arithmetic that wraps around
    implicit-conversion        a conversion nobody wrote that loses bits or changes the sign
    auto-var-init              locals that are not initialised get a fixed pattern, so a
                               pointer or an index among them fails instead of working by chance
  A build system does not see that these flags changed: after adding or dropping a
  check, `abyss clean -V asan` and build again.

  abyss build -V asan --check pointer-compare,pointer-subtract -- make BUILD={build}";

const RUN_HELP: &str = "A crash, a sanitizer report or a timeout becomes a finding with its stacks and the local
variables at that moment; see `abyss finding <id>`.

  abyss run -V asan -- demo overflow
  abyss run --probe 'vec_push: v->len, v->cap if v->len == v->cap' -- demo dot 100
  abyss run --syscall openat -- demo dot 100        # which files it opened, and which were not there

A program that does not end by itself (a daemon, a server) is served and then asked to
stop, instead of being recorded as a hang. Start it with its foreground option:

  abyss run -V asan --for 30 -- mydaemon --foreground
  abyss run -V asan --ready-port 8080 --while './load-test.sh' -- myserver -p 8080

The --while command runs in the current directory with ABYSS_PID set to the program's
process id; its output is kept next to the program's.

- Memory leaks: a run of the asan variant that ends by returning from main or calling exit
  is checked for them, and each becomes a finding with the stack that allocated the memory.
  Not for a program built for another architecture: the emulator cannot do that check.
- Coverage: a run of the cov variant records which lines, functions and branches it
  executed, also when it crashes or is stopped; see `abyss cov`.
- System calls: --syscall records what the program asks of the kernel, each call with
  its arguments and its result. It takes the kernel's names (openat,connect), a group
  (group:file, or descriptor, network, process, memory, signal, ipc), or all. It is a
  probe like the others: --max-hits bounds it and `abyss probe <id>` lists it.
- Only the process abyss starts is followed, not processes it forks.
- A variant built for another architecture runs in the configured emulator. A program that
  hangs there is recorded without a stack, because the emulator cannot be interrupted.
  Its system calls are read from the emulator's own log, as the emulator writes them.";

const COV_HELP: &str = "Coverage comes from a variant of its own, built to count what runs:

  abyss build -V cov -- make BUILD={build}
  abyss run -V cov -- demo dot 100            # each run adds its counts
  abyss cov                                   # files, most lines never run first
  abyss cov fn --missed                       # functions no run entered
  abyss cov lines vec_dot                     # the function line by line
  abyss cov lines vec.c:30 --missed           # what did not run, from line 30 on

Without --run the runs of the variant are taken together: a line counts as run when any
of them ran it. A line that is not listed has no code of its own. -V cov@riscv64 looks
at the RISC-V build.";

const PROF_RECORD_HELP: &str = "  abyss prof record -- demo dot 2000000
  abyss prof record -V plain@riscv64 -- demo dot 2000000

A program that does not end by itself is profiled while it serves, then asked to stop:

  abyss prof record --ready-port 8080 --while './load-test.sh' -- myserver -p 8080
  abyss prof record --for 30 -- mydaemon --foreground

A process that is already running is sampled where it is and left running. Its program
file is looked up in the report, and indexed first if it is not there yet:

  abyss prof record --pid 4242 --for 30
  abyss prof record --pid 4242 --while './load-test.sh'

The --while command runs in the current directory with ABYSS_PID set to the process id
of the program.";

const AFTER: &str = "Typical session:
  abyss init --clang /path/to/llvm/bin/clang
  abyss build -- make BUILD={build}            # plain variant: facts, remarks, static analysis
  abyss build -V asan -- make BUILD={build}    # same sources, AddressSanitizer + UBSan
  abyss status                                 # what has been built and recorded
  abyss fn list --sort findings                # where to look
  abyss fn show <function>                     # everything known about one function
  abyss run -V asan -- <program> <args>        # run under GDB; crashes, sanitizer reports and leaks become findings
  abyss build -V cov -- make BUILD={build}; abyss run -V cov -- <program> <args>; abyss cov
  abyss prof record -- <program> <args>; abyss prof top
  abyss dec <function>; abyss dis <function>

Every listing is bounded (--limit, --offset) and says how many rows were left out.
--json gives machine-readable output. `abyss schema` and `abyss query` expose the SQLite report.";

/// `abyss --version`: the tool's version and the clang versions it works with.
fn version_text() -> &'static str {
    static TEXT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| {
        format!("{} (clang/LLVM {}; see --supported-clang)", env!("CARGO_PKG_VERSION"), toolchain::supported_text())
    })
}

#[derive(Parser)]
#[command(name = "abyss", version = version_text(), about = ABOUT, after_help = AFTER, disable_version_flag = true)]
struct Cli {
    /// Project directory (default: nearest ancestor with .abyss)
    #[arg(short = 'C', long = "dir", global = true, value_name = "DIR")]
    dir: Option<PathBuf>,
    /// Source revision to look at (default: the latest)
    #[arg(long, global = true, value_name = "LABEL")]
    rev: Option<String>,
    /// Build variant: plain, asan, tsan, lto, cov, optionally @riscv64 (default: plain)
    #[arg(short = 'V', long, global = true, value_name = "SPEC")]
    variant: Option<String>,
    /// Binary of the variant to look at, by path suffix (default: the executable)
    #[arg(long, global = true, value_name = "PATH")]
    bin: Option<String>,
    /// Print JSON instead of text
    #[arg(long, global = true)]
    json: bool,
    /// Maximum rows or lines to print
    #[arg(long, global = true, value_name = "N")]
    limit: Option<usize>,
    /// Skip this many rows or lines first
    #[arg(long, global = true, value_name = "N", default_value_t = 0)]
    offset: usize,
    /// Do not shorten long cells
    #[arg(long, global = true)]
    wide: bool,
    /// Print version
    #[arg(long, action = clap::ArgAction::Version)]
    version: Option<bool>,
    /// Print the clang/LLVM versions this abyss supports, and whether the configured
    /// clang is one of them
    #[arg(long)]
    supported_clang: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create .abyss here and record which clang (and RISC-V toolchain) to use
    Init(InitArgs),
    /// Check the toolchain: clang, plugin, lld, GDB, perf, RISC-V pieces
    Doctor,
    /// Run a build command through the compiler wrapper and index the result
    #[command(after_help = BUILD_HELP)]
    Build {
        /// Static analysis of each source, in the plain variant: full, quick (abyss's own checks only) or off
        #[arg(long, value_name = "MODE", default_value = "full", value_parser = ["full", "quick", "off"])]
        analyze: String,
        /// The same as --analyze off
        #[arg(long, conflicts_with = "analyze")]
        no_analyze: bool,
        /// A check to add to the asan variant; the names are listed below
        #[arg(long = "check", value_name = "NAME")]
        check: Vec<String>,
        /// The build command; {build} expands to the variant's build directory
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Compiler wrapper used by `abyss build` (not for direct use)
    #[command(hide = true)]
    Cc {
        #[arg(long, default_value = "c")]
        mode: String,
        #[arg(last = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run abyss's own checks on function bodies the plugin wrote (used by the wrapper)
    #[command(hide = true)]
    CheckBodies { bodies: PathBuf, out: PathBuf },
    /// Index ELF files that were not built through `abyss build` (any toolchain)
    Index {
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Remove a variant (-V) or, with --all, every variant and the report
    Clean {
        #[arg(long)]
        all: bool,
    },
    /// Revisions, variants, binaries and run counts
    Status,
    /// Binaries indexed for the variant
    Bins,
    /// Functions of a binary
    Fn {
        #[command(subcommand)]
        cmd: FnCmd,
    },
    /// Annotated disassembly of a function (source lines, inlined code, profile samples)
    Dis {
        function: String,
        /// Do not interleave source lines
        #[arg(long)]
        no_source: bool,
    },
    /// Pseudo-C for a function, using debug info for names and types
    Dec {
        function: String,
        /// Append the instruction address to each statement
        #[arg(long)]
        addrs: bool,
        /// Append the source line to each statement
        #[arg(long)]
        lines: bool,
    },
    /// Basic blocks of a function
    Cfg { function: String },
    /// Everything known about a source line: abyss src vec.c:34
    Src { location: String },
    /// What an address is: function, source line, inlined-from chain
    What { address: String },
    /// Findings from static analysis, sanitizers and crashes, across variants
    Findings {
        /// static, asan, ubsan, tsan, leak, crash or hang
        #[arg(long)]
        facet: Option<String>,
        #[arg(long = "fn", value_name = "FUNCTION")]
        function: Option<String>,
        /// Source file (path suffix)
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        run: Option<i64>,
    },
    /// One finding with its stacks (access / allocated / freed / analyzer path / locals)
    Finding { id: i64 },
    /// Optimization remarks: what the compiler did or could not do, and why
    Remarks {
        #[arg(long = "fn", value_name = "FUNCTION")]
        function: Option<String>,
        /// missed, passed or analysis
        #[arg(long)]
        kind: Option<String>,
        /// Pass name, e.g. loop-vectorize or inline
        #[arg(long)]
        pass: Option<String>,
    },
    /// Structs by padding and size
    Records {
        #[arg(long)]
        grep: Option<String>,
    },
    /// Field layout of one struct
    Record { name: String },
    /// Global variables
    Globals {
        #[arg(long)]
        grep: Option<String>,
    },
    /// Callees (or --callers) of a function
    Calls {
        function: String,
        #[arg(long)]
        callers: bool,
        /// ast (as written), ir-compile (after optimization) or ir-lto (whole program)
        #[arg(long, default_value = "ast")]
        source: String,
    },
    /// Run a program under GDB and record the outcome: exit status, crash stack and
    /// locals, sanitizer reports, and the values seen at --probe points
    #[command(after_help = RUN_HELP)]
    Run {
        /// Record values at a location: 'file.c:42: expr, expr [if condition]' (repeatable)
        #[arg(long = "probe", value_name = "SPEC")]
        probes: Vec<String>,
        /// Record the system calls the program makes, with arguments and results: names
        /// (openat,connect), group:file (or descriptor, network, process, memory, signal,
        /// ipc), or all (repeatable)
        #[arg(long = "syscall", value_name = "NAMES")]
        syscalls: Vec<String>,
        /// Seconds before the run is interrupted and recorded as a hang; with --while and
        /// no --for, the most the command may take
        #[arg(long, default_value_t = 60.0)]
        timeout: f64,
        /// Hits recorded per probe before it is switched off
        #[arg(long, default_value_t = 200)]
        max_hits: usize,
        /// Environment variable for the program (repeatable)
        #[arg(long = "env", value_name = "NAME=VALUE")]
        env: Vec<String>,
        /// File to feed to the program's standard input
        #[arg(long)]
        stdin: Option<PathBuf>,
        #[command(flatten)]
        serve: run::ServeOpts,
        /// Program (a path, or the name of a binary of the variant) and its arguments
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Debug session, one command per call: abyss dbg start -- <program>; abyss dbg next;
    /// abyss dbg print x; abyss dbg stop (see `abyss dbg help`)
    Dbg {
        /// Session name (default: the most recently started session)
        #[arg(short = 's', long)]
        session: Option<String>,
        /// start -- <program> [args] | list | help | <session command>
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        words: Vec<String>,
    },
    #[command(hide = true)]
    DbgDaemon {
        id: String,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Sampling profiles: record, then top / lines / callers / callees / diff
    Prof {
        #[command(subcommand)]
        cmd: ProfCmd,
    },
    /// Coverage of the runs of the cov variant: by file, or `fn` / `lines`
    #[command(after_help = COV_HELP)]
    Cov {
        /// One run instead of all runs of the variant together
        #[arg(long, global = true)]
        run: Option<i64>,
        #[command(subcommand)]
        cmd: Option<CovCmd>,
    },
    /// Runs recorded for the revision
    Runs {
        #[command(subcommand)]
        cmd: Option<RunsCmd>,
    },
    /// Values recorded by one probe
    Probe { id: i64 },
    /// Terminal UI over the same report; it refreshes while builds and runs are recorded.
    /// With --dump, print one frame as text instead (what the person at the UI sees)
    Tui {
        /// Render a single frame to standard output and exit
        #[arg(long)]
        dump: bool,
        /// Keys to press before the frame is taken, e.g. "2 enter" or "/ text:vec_dot enter"
        #[arg(long, default_value = "")]
        keys: String,
        /// Frame size for --dump
        #[arg(long, default_value = "120x40", value_name = "WxH")]
        size: String,
    },
    /// Run SQL against the report (read-only)
    Query { sql: String },
    /// Tables and columns of the report
    Schema,
}

#[derive(Args)]
struct InitArgs {
    /// Path to the clang driver to build with
    #[arg(long)]
    clang: Option<String>,
    /// RISC-V toolchain prefix containing sysroot/ and (optionally) bin/qemu-riscv64
    #[arg(long, value_name = "PREFIX")]
    riscv_toolchain: Option<String>,
    #[arg(long, value_name = "DIR")]
    riscv_sysroot: Option<String>,
    #[arg(long, value_name = "DIR")]
    riscv_gcc_toolchain: Option<String>,
    /// qemu-riscv64 (user mode), used to run RISC-V programs under GDB
    #[arg(long, value_name = "PATH")]
    qemu_riscv64: Option<String>,
    /// GDB to use (must support the targets you run)
    #[arg(long, value_name = "PATH")]
    gdb: Option<String>,
}

#[derive(Subcommand)]
enum FnCmd {
    /// List functions with the numbers that say which ones deserve a look
    List {
        #[arg(long)]
        grep: Option<String>,
        /// addr, size, name, cx, frame, findings or hot
        #[arg(long, default_value = "addr")]
        sort: String,
        /// Include functions without source location (library and runtime code)
        #[arg(long)]
        all: bool,
    },
    /// Everything known about one function (name or 0xaddress)
    Show { function: String },
}

#[derive(Subcommand)]
enum ProfCmd {
    /// Profile a program: perf for native programs, a qemu plugin for emulated ones
    #[command(after_help = PROF_RECORD_HELP)]
    Record {
        /// auto, perf, gdb (native, slow, needs no perf) or qemu (riscv64 under the emulator;
        /// counts guest instructions)
        #[arg(long, default_value = "auto")]
        sampler: String,
        /// qemu sampler: guest instructions between samples
        #[arg(long, default_value_t = 200_000)]
        period: u64,
        /// perf sampling frequency in Hz
        #[arg(long, default_value_t = 1999)]
        freq: u32,
        /// perf event (default: cycles:u, falling back to cpu-clock:u)
        #[arg(long)]
        event: Option<String>,
        /// GDB sampler: milliseconds between samples
        #[arg(long, default_value_t = 20)]
        interval: u64,
        /// GDB sampler: stop after this many seconds; with --while and no --for, the most
        /// the command may take
        #[arg(long, default_value_t = 120.0)]
        timeout: f64,
        /// Environment variable for the program (repeatable)
        #[arg(long = "env", value_name = "NAME=VALUE")]
        env: Vec<String>,
        /// Sample a process that is already running instead of starting a program; it is
        /// left running. With --for (default 10 seconds) or --while
        #[arg(long, value_name = "PID", conflicts_with = "command")]
        pid: Option<i32>,
        #[command(flatten)]
        serve: run::ServeOpts,
        /// Program (a path, or the name of a binary of the variant) and its arguments
        #[arg(last = true, required_unless_present = "pid")]
        command: Vec<String>,
    },
    /// Import `perf script` text recorded on another machine (e.g. RISC-V hardware)
    Import {
        /// Output of: perf script --no-inline --show-mmap-events -F pid,tid,period,event,ip,dso
        script: PathBuf,
        /// The profiled program: a local path or the name of a binary of the variant
        program: String,
        /// Rewrite a module path from the target to a local file (repeatable)
        #[arg(long, value_name = "TARGET_PATH=LOCAL_PATH")]
        map: Vec<String>,
    },
    /// Functions by self and total time
    Top {
        #[arg(long)]
        run: Option<i64>,
        /// Credit samples in inlined code to the inlined function (useful after LTO)
        #[arg(long)]
        inlined: bool,
    },
    /// Self samples of a function by source line
    Lines {
        function: String,
        #[arg(long)]
        run: Option<i64>,
    },
    /// Who calls a function, by samples
    Callers {
        function: String,
        #[arg(long)]
        run: Option<i64>,
    },
    /// What a function calls, by samples
    Callees {
        function: String,
        #[arg(long)]
        run: Option<i64>,
    },
    /// Self-time change per function between two profile runs
    Diff { run_a: i64, run_b: i64 },
}

#[derive(Subcommand)]
enum CovCmd {
    /// Source files by lines that never ran (what `abyss cov` alone shows)
    Files,
    /// Functions by lines that never ran
    Fn {
        /// Only functions that were never entered
        #[arg(long)]
        missed: bool,
        #[arg(long)]
        grep: Option<String>,
    },
    /// The lines of a function or a source file (file.c or file.c:120), with how often
    /// each ran
    Lines {
        target: String,
        /// Only lines that never ran, and conditions with an outcome never taken
        #[arg(long)]
        missed: bool,
    },
}

#[derive(Subcommand)]
enum RunsCmd {
    /// One run: status, output tail, findings, probes, loaded modules
    Show { id: i64 },
}

/// Output is often cut short by the reader (`abyss fn list | head`). Rust turns the failed
/// write into a panic with a backtrace hint; a command-line tool should just stop, the way
/// one killed by SIGPIPE does. The signal itself stays ignored, because abyss also writes
/// to GDB and to session sockets, where a closed pipe must be an error it can report.
fn stop_quietly_on_closed_output() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = info.payload();
        let text = payload.downcast_ref::<String>().map(|s| s.as_str()).or_else(|| payload.downcast_ref::<&str>().copied());
        if text.map(|t| t.starts_with("failed printing to stdout")).unwrap_or(false) {
            std::process::exit(141); // 128 + SIGPIPE, what a shell reports for `yes | head`
        }
        default(info);
    }));
}

fn main() {
    stop_quietly_on_closed_output();
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("abyss: {e:#}");
            std::process::exit(1);
        }
    }
}

/// `abyss --supported-clang`: what this build of abyss can work with. Needs no project.
fn supported_clang(cli: &Cli) -> Result<i32> {
    let configured = Project::find(cli.dir.as_deref()).ok().and_then(|p| toolchain::resolve(&p).ok());
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "abyss": env!("CARGO_PKG_VERSION"),
                "supported": toolchain::SUPPORTED_LLVM.iter().map(|(series, tested)| serde_json::json!({ "series": series, "tested": tested })).collect::<Vec<_>>(),
                "configured": configured.as_ref().map(|tc| serde_json::json!({
                    "clang": tc.clang.to_string_lossy(),
                    "version": tc.version,
                    "supported": toolchain::is_supported(&tc.version),
                })),
            })
        );
        return Ok(0);
    }
    println!("abyss {} supports clang/LLVM:", env!("CARGO_PKG_VERSION"));
    for (series, tested) in toolchain::SUPPORTED_LLVM {
        println!("  {series}.x   (tested with {})", tested.join(", "));
    }
    match &configured {
        Some(tc) if toolchain::is_supported(&tc.version) => {
            println!("configured here: {} is clang {}: supported", tc.clang.display(), tc.version)
        }
        Some(tc) => println!(
            "configured here: {} is clang {}: NOT a supported version; the plugin may fail to build or load",
            tc.clang.display(),
            tc.version
        ),
        None => println!("no clang is configured here (abyss init --clang /path/to/bin/clang)"),
    }
    println!("The plugin is compiled against the headers of the clang you configure, once per LLVM version.");
    Ok(0)
}

fn dispatch(cli: Cli) -> Result<i32> {
    if cli.supported_clang {
        return supported_clang(&cli);
    }
    let Some(cmd) = &cli.cmd else {
        use clap::CommandFactory;
        Cli::command().print_help()?;
        return Ok(2);
    };
    // The wrapper runs once per compiler invocation; keep its path short.
    if let Cmd::Cc { mode, args } = cmd {
        return build::cmd_cc(mode, args);
    }
    if let Cmd::CheckBodies { bodies, out } = cmd {
        return build::cmd_check_bodies(bodies, out);
    }
    let project = match cmd {
        Cmd::Init(_) | Cmd::Build { .. } | Cmd::Index { .. } => Project::find_or_create(cli.dir.as_deref())?,
        _ => Project::find(cli.dir.as_deref())?,
    };
    let out = Out::new(&project, cli.json, cli.limit, cli.offset, cli.wide);
    let sel = Sel { revision: cli.rev.as_deref(), variant: cli.variant.as_deref(), binary: cli.bin.as_deref() };
    let variant = cli.variant.clone().unwrap_or_else(|| "plain".to_string());

    let Some(cmd) = cli.cmd else { return Ok(2) };
    match cmd {
        Cmd::Cc { .. } | Cmd::CheckBodies { .. } => unreachable!(),
        Cmd::Init(args) => init(&project, args)?,
        Cmd::Doctor => doctor(&project)?,
        Cmd::Build { analyze, no_analyze, check, command } => {
            let analysis = match (no_analyze, analyze.as_str()) {
                (true, _) | (_, "off") => build::Analysis::Off,
                (_, "quick") => build::Analysis::Quick,
                _ => build::Analysis::Full,
            };
            let opts = build::BuildOptions { variant, revision: cli.rev.clone(), analysis, checks: check, command };
            return build::cmd_build(&project, &opts);
        }
        Cmd::Index { files } => build::cmd_index(&project, &variant, cli.rev.as_deref(), &files)?,
        Cmd::Clean { all } => build::cmd_clean(&project, cli.variant.as_deref(), all)?,
        Cmd::Status => show::status(&project, &out)?,
        Cmd::Bins => show::binaries(&project, &sel, &out)?,
        Cmd::Fn { cmd: FnCmd::List { grep, sort, all } } => show::fn_list(&project, &sel, &out, grep.as_deref(), &sort, all)?,
        Cmd::Fn { cmd: FnCmd::Show { function } } => show::fn_show(&project, &sel, &out, &function)?,
        Cmd::Dis { function, no_source } => code::dis(&project, &sel, &out, &function, !no_source)?,
        Cmd::Dec { function, addrs, lines } => code::dec(&project, &sel, &out, &function, addrs, lines)?,
        Cmd::Cfg { function } => code::cfg(&project, &sel, &out, &function)?,
        Cmd::Src { location } => show::src(&project, &sel, &out, &location)?,
        Cmd::What { address } => show::what(&project, &sel, &out, &address)?,
        Cmd::Findings { facet, function, file, run } => {
            show::findings(&project, &sel, &out, facet.as_deref(), function.as_deref(), file.as_deref(), run)?
        }
        Cmd::Finding { id } => show::finding(&project, &out, id)?,
        Cmd::Remarks { function, kind, pass } => {
            show::remarks(&project, &sel, &out, function.as_deref(), kind.as_deref(), pass.as_deref())?
        }
        Cmd::Records { grep } => show::records(&project, &sel, &out, grep.as_deref())?,
        Cmd::Record { name } => show::record(&project, &sel, &out, &name)?,
        Cmd::Globals { grep } => show::globals(&project, &sel, &out, grep.as_deref())?,
        Cmd::Calls { function, callers, source } => show::calls(&project, &sel, &out, &function, callers, &source)?,
        Cmd::Run { probes, syscalls, timeout, max_hits, env, stdin, serve, command } => {
            let args = run::RunArgs {
                revision: cli.rev.clone(),
                variant: cli.variant.clone(),
                probes,
                syscalls,
                timeout,
                max_hits,
                env,
                stdin,
                serve,
                command,
            };
            run::cmd_run(&project, &out, &args)?
        }
        Cmd::Dbg { session, words } => {
            let args = dbg::DbgArgs { revision: cli.rev.clone(), variant: cli.variant.clone(), session, words };
            return dbg::cmd_dbg(&project, cli.json, &args);
        }
        Cmd::DbgDaemon { id, command } => dbg::cmd_daemon(&project, cli.rev.as_deref(), cli.variant.as_deref(), &id, &command)?,
        Cmd::Prof { cmd } => {
            let (rev, var) = (cli.rev.as_deref(), cli.variant.as_deref());
            match cmd {
                ProfCmd::Record { sampler, period, freq, event, interval, timeout, env, pid, serve, command } => prof::record(
                    &project,
                    &out,
                    &prof::RecordArgs {
                        revision: cli.rev.clone(),
                        variant: cli.variant.clone(),
                        sampler,
                        freq,
                        interval_ms: interval,
                        period,
                        timeout,
                        env,
                        event,
                        pid,
                        serve,
                        command,
                    },
                )?,
                ProfCmd::Import { script, program, map } => prof::import(&project, &out, rev, var, &script, &program, &map)?,
                ProfCmd::Top { run, inlined } => prof::top(&project, &out, rev, var, run, inlined)?,
                ProfCmd::Lines { function, run } => prof::lines(&project, &out, rev, var, cli.bin.as_deref(), run, &function)?,
                ProfCmd::Callers { function, run } => prof::neighbours(&project, &out, rev, var, run, &function, true)?,
                ProfCmd::Callees { function, run } => prof::neighbours(&project, &out, rev, var, run, &function, false)?,
                ProfCmd::Diff { run_a, run_b } => prof::diff(&project, &out, run_a, run_b)?,
            }
        }
        Cmd::Cov { run, cmd } => {
            let (rev, var) = (cli.rev.as_deref(), cli.variant.as_deref());
            match cmd {
                None | Some(CovCmd::Files) => cov::files(&project, &out, rev, var, run)?,
                Some(CovCmd::Fn { missed, grep }) => cov::functions(&project, &out, rev, var, run, missed, grep.as_deref())?,
                Some(CovCmd::Lines { target, missed }) => cov::lines(&project, &out, rev, var, run, &target, missed)?,
            }
        }
        Cmd::Runs { cmd: None } => show::runs(&project, &sel, &out)?,
        Cmd::Runs { cmd: Some(RunsCmd::Show { id }) } => show::run_show(&project, &out, id)?,
        Cmd::Probe { id } => show::probe(&project, &out, id)?,
        Cmd::Tui { dump, keys, size } => {
            // The user's pane arrangement lives with their other settings, not in the
            // project: it is about the person, and the report stays read-only for the UI.
            let config_dir = match std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
                Some(dir) => Some(PathBuf::from(dir)),
                None => std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")),
            };
            let opts = abyss_tui::TuiOptions {
                revision: cli.rev.clone(),
                variant: cli.variant.clone(),
                binary: cli.bin.clone(),
                layout_file: config_dir.map(|dir| dir.join("abyss").join("tui.json")),
            };
            if dump {
                let (w, h) = size
                    .split_once(['x', 'X'])
                    .and_then(|(w, h)| Some((w.parse::<u16>().ok()?, h.parse::<u16>().ok()?)))
                    .ok_or_else(|| anyhow::anyhow!("--size expects WIDTHxHEIGHT, e.g. 120x40"))?;
                println!("{}", abyss_tui::dump(&project, &opts, &keys, w, h)?);
            } else {
                abyss_tui::run(&project, &opts)?;
            }
        }
        Cmd::Query { sql } => show::query(&project, &out, &sql)?,
        Cmd::Schema => show::schema(&project, &out)?,
    }
    Ok(0)
}

fn init(project: &Project, args: InitArgs) -> Result<()> {
    let mut config: Config = project.config();
    if let Some(clang) = args.clang {
        let path = toolchain::which(&clang).ok_or_else(|| anyhow::anyhow!("clang not found at `{clang}`"))?;
        config.clang = Some(path.canonicalize().unwrap_or(path).to_string_lossy().to_string());
    }
    if let Some(prefix) = args.riscv_toolchain {
        let prefix = PathBuf::from(prefix);
        let prefix = prefix.canonicalize().unwrap_or(prefix);
        if !prefix.join("sysroot").is_dir() {
            bail!("{} has no sysroot/ directory; pass --riscv-sysroot and --riscv-gcc-toolchain separately", prefix.display());
        }
        config.riscv_sysroot = Some(prefix.join("sysroot").to_string_lossy().to_string());
        config.riscv_gcc_toolchain = Some(prefix.to_string_lossy().to_string());
        let qemu = prefix.join("bin/qemu-riscv64");
        if qemu.is_file() {
            config.qemu_riscv64 = Some(qemu.to_string_lossy().to_string());
        }
    }
    for (value, slot) in [
        (args.riscv_sysroot, &mut config.riscv_sysroot),
        (args.riscv_gcc_toolchain, &mut config.riscv_gcc_toolchain),
        (args.qemu_riscv64, &mut config.qemu_riscv64),
        (args.gdb, &mut config.gdb),
    ] {
        if value.is_some() {
            *slot = value;
        }
    }
    project.save_config(&config)?;
    println!("abyss project at {}", project.root.display());
    doctor(project)
}

/// Report what works with the configured toolchain, and what each gap costs.
fn doctor(project: &Project) -> Result<()> {
    let config = project.config();
    let mut problems = 0;
    let mut line = |ok: bool, what: &str, detail: String| {
        println!("{} {what}: {detail}", if ok { "ok  " } else { "MISS" });
        if !ok {
            problems += 1;
        }
    };
    match toolchain::resolve(project) {
        Ok(tc) => {
            let supported = toolchain::is_supported(&tc.version);
            line(
                true,
                "clang",
                format!("{} (version {}, {})", tc.clang.display(), tc.version, if supported { "supported" } else { "not a supported version" }),
            );
            if !supported {
                println!(
                    "     note: this abyss supports clang/LLVM {}; with another version the plugin may fail to build or load",
                    toolchain::supported_text()
                );
            }
            match toolchain::ensure_plugins(&tc) {
                Ok(p) => line(true, "plugin", p.plugin.display().to_string()),
                Err(e) => line(false, "plugin", format!("{e:#}")),
            }
            let lld = tc.bin.join("ld.lld");
            line(lld.is_file(), "lld (lto variant)", if lld.is_file() { lld.display().to_string() } else { "no ld.lld next to clang; `-V lto` is unavailable".into() });
            let asan = std::process::Command::new(&tc.clang).arg("-print-file-name=libclang_rt.asan.a").output().ok();
            let has_asan = asan.map(|o| String::from_utf8_lossy(&o.stdout).trim().contains('/')).unwrap_or(false);
            line(
                has_asan,
                &format!("sanitizer runtime ({})", std::env::consts::ARCH),
                if has_asan { "present".into() } else { "compiler-rt not installed; `-V asan` and `-V tsan` are unavailable".into() },
            );
            // Coverage needs the profile runtime to link against and the two tools that
            // read what a run wrote.
            let profile = std::process::Command::new(&tc.clang).arg("-print-file-name=libclang_rt.profile.a").output().ok();
            let has_profile = profile.map(|o| String::from_utf8_lossy(&o.stdout).trim().contains('/')).unwrap_or(false);
            let tools = tc.bin.join("llvm-profdata").is_file() && tc.bin.join("llvm-cov").is_file();
            line(
                has_profile && tools,
                "coverage (cov variant)",
                match (has_profile, tools) {
                    (true, true) => "profile runtime, llvm-profdata and llvm-cov present".into(),
                    (false, _) => "no profile runtime in compiler-rt; `-V cov` is unavailable".into(),
                    (_, false) => "no llvm-profdata / llvm-cov next to clang; coverage of a run cannot be read".into(),
                },
            );
        }
        Err(e) => line(false, "clang", format!("{e:#}")),
    }
    let gdb = config.gdb.clone().unwrap_or_else(|| "gdb".into());
    match toolchain::which(&gdb) {
        Some(p) => line(true, "gdb (abyss run, sessions)", p.display().to_string()),
        None => line(false, "gdb (abyss run, sessions)", format!("`{gdb}` not found; runs and debug sessions are unavailable")),
    }
    match toolchain::which("perf") {
        Some(p) => {
            let paranoid = std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid").unwrap_or_default();
            let level: i32 = paranoid.trim().parse().unwrap_or(99);
            line(level <= 2, "perf (abyss prof)", format!("{} (perf_event_paranoid={})", p.display(), paranoid.trim()));
        }
        None => line(false, "perf (abyss prof)", "not found; profiling is unavailable".into()),
    }
    let host = abyss_db::project::Target::host();
    match host {
        Some(h) => println!("--   host: {} (variants without @target are built for it and run directly)", h.name()),
        None => println!(
            "--   host: {} (abyss cannot build for it; every variant needs an explicit @x86_64 or @riscv64)",
            std::env::consts::ARCH
        ),
    }
    if host == Some(abyss_db::project::Target::Riscv64) {
        // On a RISC-V machine RISC-V is the native target: no sysroot, no emulator.
        if problems > 0 {
            println!("{problems} item(s) missing; the features named above are unavailable until they are fixed");
        }
        return Ok(());
    }
    match (&config.riscv_sysroot, &config.qemu_riscv64) {
        (Some(sysroot), qemu) => {
            line(std::path::Path::new(sysroot).is_dir(), "riscv64 sysroot", sysroot.clone());
            if let Ok(tc) = toolchain::resolve(project) {
                let rt = std::process::Command::new(&tc.clang)
                    .args(["--target=riscv64-unknown-linux-gnu", "-print-file-name=libclang_rt.asan.a"])
                    .output()
                    .ok();
                let has = rt.map(|o| String::from_utf8_lossy(&o.stdout).trim().contains('/')).unwrap_or(false);
                line(
                    has,
                    "sanitizer runtime (riscv64)",
                    if has {
                        "present".into()
                    } else {
                        "no compiler-rt for riscv64 in this LLVM install; `-V asan@riscv64` and `-V tsan@riscv64` are \
                         unavailable (tools/riscv64-compiler-rt.sh adds it)"
                            .into()
                    },
                );
                let rt = std::process::Command::new(&tc.clang)
                    .args(["--target=riscv64-unknown-linux-gnu", "-print-file-name=libclang_rt.profile.a"])
                    .output()
                    .ok();
                let has = rt.map(|o| String::from_utf8_lossy(&o.stdout).trim().contains('/')).unwrap_or(false);
                line(
                    has,
                    "coverage runtime (riscv64)",
                    if has {
                        "present".into()
                    } else {
                        "no compiler-rt for riscv64 in this LLVM install; `-V cov@riscv64` is unavailable \
                         (tools/riscv64-compiler-rt.sh adds it)"
                            .into()
                    },
                );
            }
            match qemu {
                Some(q) => line(std::path::Path::new(q).is_file(), "qemu-riscv64 (running riscv64 programs)", q.clone()),
                None => line(false, "qemu-riscv64 (running riscv64 programs)", "not configured; riscv64 variants can be built and inspected but not run".into()),
            }
        }
        (None, _) => println!("--   riscv64: not configured (abyss init --riscv-toolchain <prefix>)"),
    }
    if problems > 0 {
        println!("{problems} item(s) missing; the features named above are unavailable until they are fixed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_help_of_build_lists_every_check() {
        for (name, _) in build::CHECKS {
            assert!(BUILD_HELP.contains(&format!("\n    {name} ")), "`{name}` is not in the help of `abyss build`");
        }
    }
}
