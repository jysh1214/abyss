//! `abyss build` and the compiler wrapper it puts in front of clang.
//!
//! `abyss build -- <command>` runs the project's own build with CC/CXX (and the first
//! PATH entry) pointing at shims that call `abyss cc`. The wrapper adds the flags a
//! variant needs, loads the plugin, optionally analyses each source (the clang static
//! analyzer, and abyss's own checks from `abyss-check`), and notes every link step so
//! the produced binaries can be indexed afterwards.

use crate::toolchain::{self, fnv_hex, Toolchain};
use abyss_db::project::{Kind, Project, Target, VariantSpec};
use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const C_EXTENSIONS: [&str; 4] = ["c", "i", "m", "h"];
const CXX_EXTENSIONS: [&str; 9] = ["cc", "cpp", "cxx", "C", "c++", "cp", "ii", "mm", "hpp"];

fn extension(arg: &str) -> &str {
    Path::new(arg).extension().and_then(|e| e.to_str()).unwrap_or("")
}

fn is_source(arg: &str) -> bool {
    !arg.starts_with('-') && (C_EXTENSIONS.contains(&extension(arg)) || CXX_EXTENSIONS.contains(&extension(arg)))
}

fn is_link_input(arg: &str) -> bool {
    !arg.starts_with('-') && matches!(extension(arg), "o" | "a" | "so" | "obj" | "lo")
        || arg.contains(".so.")
}

fn absolute(path: &str) -> String {
    let cwd = std::env::current_dir().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    abyss_elf::normalize_path(&cwd, path)
}

/// What the asan variant checks without being asked. Beyond AddressSanitizer and the
/// checks `undefined` stands for:
///
/// - `local-bounds`: an access outside an object whose size the compiler knows. It also
///   sees the access that lands in a neighbouring object, past the guard AddressSanitizer
///   puts around each one.
/// - `nullability`: a null pointer where the code says `_Nonnull`.
/// - `vptr`: a C++ object used as a type it is not. See [`asan_sanitizers`] for where.
const ASAN_ALWAYS: [&str; 5] = ["address", "undefined", "local-bounds", "nullability", "vptr"];

/// Checks the asan variant adds only when asked to (`abyss build --check`), with what
/// each one reports. They are not on by themselves because they also report code that
/// is correct, or because they change what the program does.
pub const CHECKS: [(&str, &str); 7] = [
    ("vptr", "C++ objects used as a type they are not, also in code built for a shared library (-fPIC)"),
    ("pointer-compare", "comparing two pointers that point into different objects"),
    ("pointer-subtract", "subtracting two pointers that point into different objects"),
    ("float-divide-by-zero", "a floating-point division by zero"),
    ("unsigned-integer-overflow", "unsigned arithmetic that wraps around"),
    ("implicit-conversion", "a conversion nobody wrote that loses bits or changes the sign"),
    ("auto-var-init", "fill local variables that are not initialised with a fixed pattern"),
];

/// The checks of [`CHECKS`] that are names for `-fsanitize=`.
const ASAN_ON_REQUEST: [&str; 5] =
    ["pointer-compare", "pointer-subtract", "float-divide-by-zero", "unsigned-integer-overflow", "implicit-conversion"];

/// The names given to `--check`, each of which may be a comma-separated list, in the
/// order of [`CHECKS`] and without repeats.
pub fn parse_checks(given: &[String]) -> Result<Vec<String>> {
    let mut wanted = BTreeSet::new();
    for name in given.iter().flat_map(|g| g.split(',')).map(str::trim).filter(|n| !n.is_empty()) {
        if !CHECKS.iter().any(|(known, _)| *known == name) {
            let known: Vec<&str> = CHECKS.iter().map(|(n, _)| *n).collect();
            bail!("unknown check `{name}`; the asan variant can add: {}", known.join(", "));
        }
        wanted.insert(name);
    }
    Ok(CHECKS.iter().map(|(n, _)| *n).filter(|n| wanted.contains(n)).map(str::to_string).collect())
}

/// The last of `-frtti` and `-fno-rtti` decides; without either, C++ has run-time type
/// information.
fn has_rtti(args: &[String]) -> bool {
    args.iter()
        .rev()
        .find_map(|a| match a.as_str() {
            "-frtti" => Some(true),
            "-fno-rtti" => Some(false),
            _ => None,
        })
        .unwrap_or(true)
}

/// True for code that is compiled to go into a shared library.
fn is_shared_code(args: &[String]) -> bool {
    args.iter().any(|a| a == "-shared")
        || args
            .iter()
            .rev()
            .find_map(|a| match a.as_str() {
                "-fPIC" | "-fpic" => Some(true),
                "-fPIE" | "-fpie" | "-fno-PIC" | "-fno-pic" | "-fno-PIE" | "-fno-pie" => Some(false),
                _ => None,
            })
            .unwrap_or(false)
}

/// The names for `-fsanitize=` in the asan variant: all of them without `args` (what
/// `abyss status` shows), or the ones that fit the compiler invocation `args`.
///
/// `vptr` is the one that does not fit everywhere:
/// - clang refuses it together with `-fno-rtti`;
/// - code with the check needs a part of the runtime that is linked only into a program
///   linked as C++. A shared library can be loaded by a program that is not, which
///   would then not start, so code built for a shared library gets the check only when
///   it is asked for by name.
///
/// A check the project's own flags switch off (`-fno-sanitize=`) stays off, except the
/// two that make the variant what it is.
fn asan_sanitizers(checks: &[String], args: Option<&[String]>) -> Vec<String> {
    let asked = |name: &str| checks.iter().any(|c| c == name);
    let mut names: Vec<String> = ASAN_ALWAYS.iter().map(|n| n.to_string()).collect();
    names.extend(ASAN_ON_REQUEST.iter().filter(|n| asked(n)).map(|n| n.to_string()));
    let Some(args) = args else { return names };
    if !has_rtti(args) || (is_shared_code(args) && !asked("vptr")) {
        names.retain(|n| n != "vptr");
    }
    let off: BTreeSet<&str> =
        args.iter().filter_map(|a| a.strip_prefix("-fno-sanitize=")).flat_map(|list| list.split(',')).collect();
    names.retain(|n| n == "address" || n == "undefined" || !off.contains(n.as_str()));
    names
}

/// The asan variant's flags for a compile, or for a link alone, given the names for
/// `-fsanitize=`.
fn asan_flags(names: &[String], checks: &[String], compiling: bool) -> Vec<String> {
    let mut flags = vec![format!("-fsanitize={}", names.join(","))];
    if !compiling {
        return flags;
    }
    if names.iter().any(|n| n == "local-bounds") {
        // As clang has it, this check ends the program with an illegal instruction and
        // says nothing. These two make it a report like the others, after which the
        // program goes on, so that AddressSanitizer can still say what it sees.
        flags.push("-fno-sanitize-trap=local-bounds".into());
        flags.push("-fsanitize-recover=local-bounds".into());
    }
    flags.push("-fno-optimize-sibling-calls".into());
    if checks.iter().any(|c| c == "auto-var-init") {
        flags.push("-ftrivial-auto-var-init=pattern".into());
    }
    flags
}

/// True when a link names a C++ standard library itself, which a link through the C
/// driver has to do when C++ objects are part of it.
fn names_cxx_library(args: &[String]) -> bool {
    const FILES: [&str; 3] = ["libstdc++", "libc++", "libsupc++"];
    let is_file = |name: &str| FILES.iter().any(|f| name.starts_with(f));
    let mut previous = "";
    for a in args {
        // `-lNAME`, `-l NAME` and `-l:FILE` name a library; what is not an option is a file.
        let library = if previous == "-l" { Some(a.as_str()) } else { a.strip_prefix("-l").filter(|n| !n.is_empty()) };
        previous = a;
        let found = match library {
            Some(name) => match name.strip_prefix(':') {
                Some(file) => is_file(file),
                None => name.starts_with("stdc++") || name.starts_with("c++") || name == "supc++",
            },
            None => !a.starts_with('-') && is_file(a.rsplit('/').next().unwrap_or(a)),
        };
        if found {
            return true;
        }
    }
    false
}

/// Flags abyss adds to a compile of a variant: to every compile without `args` (shown
/// in `abyss status`), or to the compiler invocation `args`. `checks` are the ones asked
/// for with `--check`.
pub fn variant_compile_flags(spec: &VariantSpec, checks: &[String], args: Option<&[String]>) -> Vec<String> {
    let mut flags: Vec<String> = vec!["-g".into(), "-fno-omit-frame-pointer".into(), "-fstack-size-section".into()];
    match spec.kind {
        Kind::Plain => flags.push("-fsave-optimization-record".into()),
        Kind::Asan => flags.extend(asan_flags(&asan_sanitizers(checks, args), checks, true)),
        Kind::Tsan => flags.push("-fsanitize=thread".into()),
        Kind::Lto => flags.push("-flto".into()),
        Kind::Cov => {
            flags.push("-fprofile-instr-generate".into());
            flags.push("-fcoverage-mapping".into());
            // Lets the program update its counters in the file as it runs, so a run that
            // crashes or is ended by a signal still leaves its coverage behind.
            flags.push("-mllvm".into());
            flags.push("-runtime-counter-relocation".into());
        }
    }
    flags
}

/// Cross-compilation flags. A variant for the machine's own architecture needs none: the
/// compiler's default target, headers and libraries are already the right ones.
fn target_flags(spec: &VariantSpec, host: Option<Target>, sysroot: Option<&str>, gcc_toolchain: Option<&str>) -> Vec<String> {
    let mut flags = Vec::new();
    if Some(spec.target) == host {
        return flags;
    }
    if spec.target == Target::X86_64 {
        flags.push("--target=x86_64-unknown-linux-gnu".to_string());
    }
    if spec.target == Target::Riscv64 {
        flags.push("--target=riscv64-unknown-linux-gnu".to_string());
        if let Some(s) = sysroot {
            flags.push(format!("--sysroot={s}"));
        }
        if let Some(g) = gcc_toolchain {
            flags.push(format!("--gcc-toolchain={g}"));
        }
    }
    flags
}

fn write_shims(project: &Project) -> Result<PathBuf> {
    let dir = project.shims_dir();
    std::fs::create_dir_all(&dir)?;
    let exe = std::env::current_exe().context("locating the abyss executable")?;
    for (name, mode) in [("cc", "c"), ("gcc", "c"), ("clang", "c"), ("c++", "c++"), ("g++", "c++"), ("clang++", "c++")] {
        let path = dir.join(name);
        let script = format!("#!/bin/sh\nexec '{}' cc --mode {mode} -- \"$@\"\n", exe.display());
        if std::fs::read_to_string(&path).map(|old| old != script).unwrap_or(true) {
            std::fs::write(&path, script)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            }
        }
    }
    Ok(dir)
}

/// What static analysis a build of the plain variant does on each source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Analysis {
    /// The clang static analyzer and abyss's own checks.
    Full,
    /// abyss's own checks only: one more parse of each source, and no more.
    Quick,
    Off,
}

impl Analysis {
    /// How the wrapper is told, in `ABYSS_ANALYZE`.
    fn as_env(self) -> &'static str {
        match self {
            Analysis::Full => "1",
            Analysis::Quick => "quick",
            Analysis::Off => "0",
        }
    }

    fn from_env(value: Option<&str>) -> Analysis {
        match value {
            Some("1") => Analysis::Full,
            Some("quick") => Analysis::Quick,
            _ => Analysis::Off,
        }
    }
}

pub struct BuildOptions {
    pub variant: String,
    pub revision: Option<String>,
    pub analysis: Analysis,
    /// What `--check` was given, as typed.
    pub checks: Vec<String>,
    pub command: Vec<String>,
}

/// The flags recorded for the variant when it was last built, in any revision.
fn flags_of_last_build(project: &Project, variant: &str) -> Option<String> {
    if !project.db_path().exists() {
        return None;
    }
    let db = project.open_db().ok()?;
    let last = "SELECT flags FROM variant WHERE name = ?1 ORDER BY id DESC LIMIT 1";
    let rows = db.query(last, &[abyss_db::text(variant)]).ok()?;
    rows.rows.first().map(|r| r[0].show()).filter(|f| !f.is_empty())
}

pub fn cmd_build(project: &Project, opts: &BuildOptions) -> Result<i32> {
    if opts.command.is_empty() {
        bail!("nothing to run; usage: abyss build [-V variant] -- <build command>");
    }
    let spec = VariantSpec::parse(&opts.variant)?;
    let checks = parse_checks(&opts.checks)?;
    if !checks.is_empty() && spec.kind != Kind::Asan {
        bail!(
            "--check adds checks to the asan variant; this is the {} variant (abyss build -V asan --check ...)",
            spec.name
        );
    }
    let config = project.config();
    let tc = toolchain::resolve(project)?;
    let plugins = toolchain::ensure_plugins(&tc)?;
    if !spec.target.is_host() {
        match spec.target {
            Target::Riscv64 if config.riscv_sysroot.is_none() => {
                bail!("cross-building for riscv64 needs a sysroot; run `abyss init --riscv-toolchain <prefix>` (or --riscv-sysroot)")
            }
            Target::X86_64 => bail!(
                "cross-building for x86_64 from this {} machine is not supported yet (only riscv64 has a cross setup)",
                std::env::consts::ARCH
            ),
            _ => {}
        }
    }
    if spec.kind == Kind::Lto && !tc.bin.join("ld.lld").is_file() {
        bail!("the lto variant links with lld, but there is no ld.lld next to {}", tc.clang.display());
    }

    let fragments = project.fragment_dir(&spec.name);
    let build_dir = project.build_dir(&spec.name);
    std::fs::create_dir_all(&fragments)?;
    std::fs::create_dir_all(&build_dir)?;
    let links = project.links_path(&spec.name);
    std::fs::write(&links, "")?;
    let shims = write_shims(project)?;

    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut entries = vec![shims.clone()];
    entries.extend(std::env::split_paths(&path).filter(|p| *p != shims));
    let new_path = std::env::join_paths(entries)?;

    let build_dir_text = build_dir.to_string_lossy().to_string();
    let command: Vec<String> = opts.command.iter().map(|a| a.replace("{build}", &build_dir_text)).collect();
    let analysis = if spec.kind == Kind::Plain { opts.analysis } else { Analysis::Off };
    // A build system rebuilds what changed in the sources. It does not see that the
    // flags behind the compiler wrapper are no longer the ones of the last build.
    let flags = variant_compile_flags(&spec, &checks, None).join(" ");
    let other_flags = flags_of_last_build(project, &spec.name).is_some_and(|last| last != flags);

    let status = Command::new(&command[0])
        .args(&command[1..])
        .env("PATH", new_path)
        .env("CC", shims.join("cc"))
        .env("CXX", shims.join("c++"))
        .env("ABYSS_ROOT", &project.root)
        .env("ABYSS_VARIANT", &spec.name)
        .env("ABYSS_BUILD_DIR", &build_dir)
        .env("ABYSS_FRAGMENT_DIR", &fragments)
        .env("ABYSS_LINKS", &links)
        .env("ABYSS_CC_REAL", &tc.clang)
        .env("ABYSS_CXX_REAL", &tc.clangxx)
        .env("ABYSS_PLUGIN", &plugins.plugin)
        .env("ABYSS_PASS_PLUGIN", &plugins.pass)
        .env("ABYSS_ANALYZE", analysis.as_env())
        .env("ABYSS_CHECKS", checks.join(","))
        .env("ABYSS_RISCV_SYSROOT", config.riscv_sysroot.clone().unwrap_or_default())
        .env("ABYSS_RISCV_GCC", config.riscv_gcc_toolchain.clone().unwrap_or_default())
        .status()
        .with_context(|| format!("running `{}`", command[0]))?;
    let code = status.code().unwrap_or(1);
    if code != 0 {
        eprintln!("abyss: the build command exited with status {code}; indexing what was produced");
    }

    let revision = toolchain::revision_label(&project.root, opts.revision.as_deref());
    let mut outputs = linked_outputs(&links);
    let relinked = !outputs.is_empty();
    if !relinked {
        // An up-to-date build links nothing. The binaries indexed last time are still the
        // variant's binaries; index them again in case they changed behind our back.
        outputs = known_binaries(project, &revision, &spec.name);
    }
    let summary = record_build(project, &spec, &revision, &tc, &outputs, &flags)?;
    print!("{summary}");
    if other_flags {
        println!(
            "note: abyss adds other flags to this variant than when it was last built ({flags}). The build system \
             does not know: what it did not compile again keeps the old ones. To apply them everywhere, \
             `abyss clean -V {}` and build again.",
            spec.name
        );
    }
    if !relinked && code == 0 {
        if outputs.is_empty() {
            println!(
                "note: no link step went through the wrapper. Does the build use $CC / $CXX (or cc, gcc, clang by name)? \
                 Nothing was indexed; `abyss index <elf>` indexes a binary directly."
            );
        } else {
            println!("note: the build was up to date (nothing was linked)");
        }
    }
    Ok(code)
}

/// Binaries already indexed for this variant that still exist on disk.
fn known_binaries(project: &Project, revision: &str, variant: &str) -> Vec<PathBuf> {
    let Ok(db) = project.open_db() else { return Vec::new() };
    let rows = db.query(
        "SELECT b.path FROM binary b JOIN variant v ON v.id = b.variant_id JOIN revision r ON r.id = v.revision_id
         WHERE r.label = ?1 AND v.name = ?2 ORDER BY b.id",
        &[abyss_db::text(revision), abyss_db::text(variant)],
    );
    match rows {
        Ok(t) => t.rows.iter().map(|r| PathBuf::from(r[0].show())).filter(|p| p.is_file()).collect(),
        Err(_) => Vec::new(),
    }
}

/// Remove a variant: its build directory, fragments and everything recorded for it in the
/// latest revision. With `all`, remove every variant and the report itself.
pub fn cmd_clean(project: &Project, variant: Option<&str>, all: bool) -> Result<()> {
    if all {
        for name in ["variants", "runs", "sessions", "shims", "sources", "objects"] {
            let _ = std::fs::remove_dir_all(project.dir.join(name));
        }
        for name in ["report.db", "report.db-wal", "report.db-shm"] {
            let _ = std::fs::remove_file(project.dir.join(name));
        }
        println!("removed all variants, runs and the report (config.json kept)");
        return Ok(());
    }
    let Some(variant) = variant else { bail!("name a variant with -V, or pass --all") };
    let spec = VariantSpec::parse(variant)?;
    let _ = std::fs::remove_dir_all(project.variant_dir(&spec.name));
    if project.db_path().exists() {
        let db = project.open_db()?;
        let n = db.conn.execute(
            "DELETE FROM variant WHERE name = ?1 AND revision_id = (SELECT max(id) FROM revision)",
            abyss_db::rusqlite::params![spec.name],
        )?;
        println!("removed variant {} ({} report entry)", spec.name, n);
    } else {
        println!("removed variant {}", spec.name);
    }
    Ok(())
}

/// Existing ELF executables and shared objects named by the wrapper's link log.
fn linked_outputs(links: &Path) -> Vec<PathBuf> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in std::fs::read_to_string(links).unwrap_or_default().lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let Some(path) = v.get("out").and_then(|o| o.as_str()) else { continue };
        let path = PathBuf::from(path);
        if path.is_file() && abyss_elf::is_elf(&path) && seen.insert(path.clone()) {
            out.push(path);
        }
    }
    out
}

/// Index binaries and fragments of one variant and describe the result. `flags` are the
/// ones abyss added to the compiles.
pub fn record_build(
    project: &Project,
    spec: &VariantSpec,
    revision: &str,
    tc: &Toolchain,
    outputs: &[PathBuf],
    flags: &str,
) -> Result<String> {
    let db = project.open_db()?;
    let revision_id = db.ensure_revision(revision)?;
    let variant_id = db.ensure_variant(revision_id, &spec.name, spec.kind.name(), spec.target.name(), flags)?;
    let mut text = format!("abyss: revision {revision}, variant {} (clang {})\n", spec.name, tc.version);
    for path in outputs {
        match abyss_index::index_binary(&db, Some(variant_id), path) {
            Ok(s) => text.push_str(&format!(
                "  {} {}: {} functions ({} with debug info), {} line ranges, {} inlined call sites\n",
                if s.unchanged { "unchanged" } else { "indexed" },
                project.short(&path.to_string_lossy()),
                s.functions,
                s.with_debug,
                s.lines,
                s.inline_sites
            )),
            Err(e) => text.push_str(&format!("  skipped {}: {e:#}\n", project.short(&path.to_string_lossy()))),
        }
    }
    let facts = abyss_index::ingest_variant_facts(&db, variant_id, &project.fragment_dir(&spec.name))?;
    text.push_str(&format!(
        "  compiler facts: {} translation units, {} functions, {} call edges, {} structs, {} loops{}\n",
        facts.fragments,
        facts.functions,
        facts.call_edges,
        facts.records,
        facts.loops,
        if facts.lto_functions > 0 { format!(", {} functions after LTO", facts.lto_functions) } else { String::new() }
    ));
    if facts.remarks > 0 {
        text.push_str(&format!("  optimization remarks: {} ({} missed)\n", facts.remarks, facts.missed_remarks));
    }
    if spec.kind == Kind::Plain {
        text.push_str(&format!("  static analyzer findings: {}\n", facts.static_findings));
        text.push_str(&format!("  findings of abyss's own checks: {}\n", facts.check_findings));
        if let Some(first) = facts.analyzer_stopped.first() {
            let more = match facts.analyzer_stopped.len() - 1 {
                0 => String::new(),
                n => format!(" and {n} more"),
            };
            text.push_str(&format!(
                "  warning: the static analyzer did not finish on {}{more}, and has no findings there\n",
                project.short(first)
            ));
        }
    }
    for skipped in facts.skipped.iter().take(5) {
        text.push_str(&format!("  warning: {skipped}\n"));
    }
    crate::run::keep_sources(&db);
    Ok(text)
}

pub fn cmd_index(project: &Project, variant: &str, revision: Option<&str>, paths: &[PathBuf]) -> Result<()> {
    let spec = VariantSpec::parse(variant)?;
    let db = project.open_db()?;
    let revision = toolchain::revision_label(&project.root, revision);
    let revision_id = db.ensure_revision(&revision)?;
    let variant_id = db.ensure_variant(revision_id, &spec.name, spec.kind.name(), spec.target.name(), "")?;
    for path in paths {
        let s = abyss_index::index_binary(&db, Some(variant_id), path)?;
        println!(
            "indexed {} ({}, build id {}): {} functions ({} with debug info), {} line ranges",
            path.display(),
            s.arch,
            &s.build_id[..s.build_id.len().min(16)],
            s.functions,
            s.with_debug,
            s.lines
        );
    }
    crate::run::keep_sources(&db);
    Ok(())
}

// ---------------------------------------------------------------------------------------
// The wrapper
// ---------------------------------------------------------------------------------------

struct Invocation {
    sources: Vec<String>,
    output: Option<String>,
    compile_only: bool,
    preprocess_only: bool,
    has_link_inputs: bool,
}

fn classify(args: &[String]) -> Invocation {
    let mut inv = Invocation {
        sources: Vec::new(),
        output: None,
        compile_only: false,
        preprocess_only: false,
        has_link_inputs: false,
    };
    // Options whose value is the next argument; that value must not be taken for an input.
    const TAKES_VALUE: [&str; 22] = [
        "-o", "-I", "-D", "-U", "-L", "-l", "-x", "-include", "-isystem", "-iquote", "-idirafter", "-isysroot",
        "-MF", "-MT", "-MQ", "-Xclang", "-Xlinker", "-Xassembler", "-Xpreprocessor", "-target", "-arch", "-T",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-c" | "-S" => inv.compile_only = true,
            "-E" | "-M" | "-MM" | "-fsyntax-only" | "--analyze" => inv.preprocess_only = true,
            "-o" => {
                inv.output = args.get(i + 1).cloned();
                i += 1;
            }
            _ if a.starts_with("-o") && a.len() > 2 && !a.starts_with("-object") => inv.output = Some(a[2..].to_string()),
            _ if TAKES_VALUE.contains(&a) => i += 1,
            _ if is_source(a) => inv.sources.push(a.to_string()),
            _ if is_link_input(a) => inv.has_link_inputs = true,
            _ => {}
        }
        i += 1;
    }
    inv
}

/// True for the throw-away compiles a build system runs to find out what the compiler is
/// and what it supports: CMake's compiler identification and `try_compile` checks (run
/// in a directory under `CMakeFiles/`), and autoconf's `conftest` programs.
///
/// They must see the same code-generation flags as the real build, so that "does this
/// link with the sanitizer" gets the right answer, but they are not part of the program:
/// no facts, no analysis, and their outputs are not binaries to index.
fn is_probe(inv: &Invocation, cwd: &str) -> bool {
    if cwd.contains("/CMakeFiles/") {
        return true;
    }
    inv.sources.iter().any(|s| {
        let name = Path::new(s).file_name().and_then(|n| n.to_str()).unwrap_or("");
        name.starts_with("conftest.") || s.contains("/CMakeFiles/")
    })
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

/// `abyss cc --mode c|c++ -- <compiler arguments>`; returns the compiler's exit status.
pub fn cmd_cc(mode: &str, args: &[String]) -> Result<i32> {
    let real = env(if mode == "c++" { "ABYSS_CXX_REAL" } else { "ABYSS_CC_REAL" });
    let (Some(real), Some(variant)) = (real, env("ABYSS_VARIANT")) else {
        bail!("`abyss cc` is the compiler wrapper used by `abyss build`; run your build through `abyss build -- <command>`");
    };
    let spec = VariantSpec::parse(&variant)?;
    let inv = classify(args);
    let compiles = !inv.sources.is_empty() && !inv.preprocess_only;
    let links = !inv.compile_only && !inv.preprocess_only && (inv.has_link_inputs || !inv.sources.is_empty());
    let sysroot = env("ABYSS_RISCV_SYSROOT");
    let gcc = env("ABYSS_RISCV_GCC");
    let targets = target_flags(&spec, Target::host(), sysroot.as_deref(), gcc.as_deref());
    if !compiles && !links && inv.sources.is_empty() && !inv.has_link_inputs {
        // --version, -dumpmachine, assembling a .S file ...: nothing of ours to add, but
        // the answer (or the object) must still be for the variant's target.
        return run(&real, args, &targets);
    }
    let cwd = std::env::current_dir().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let probe = is_probe(&inv, &cwd);
    let fragments = if probe { None } else { env("ABYSS_FRAGMENT_DIR").map(PathBuf::from) };
    let plugin = if probe { None } else { env("ABYSS_PLUGIN") };

    let checks: Vec<String> = env("ABYSS_CHECKS").map(|c| c.split(',').map(str::to_string).collect()).unwrap_or_default();
    let mut extra: Vec<String> = targets.clone();
    if compiles {
        let mut flags = variant_compile_flags(&spec, &checks, Some(args));
        flags.retain(|f| f != "-fsave-optimization-record");
        extra.extend(flags);
        if let Some(plugin) = &plugin {
            extra.push(format!("-fplugin={plugin}"));
            extra.push(format!("-fpass-plugin={plugin}"));
        }
        // One record file per object; only well defined for "one source, one object".
        if let (Kind::Plain, Some(dir), [source], Some(out), true) =
            (spec.kind, &fragments, inv.sources.as_slice(), &inv.output, inv.compile_only)
        {
            let stem = dir.join(fnv_hex(absolute(out).as_bytes()));
            extra.push("-fsave-optimization-record".into());
            extra.push(format!("-foptimization-record-file={}.opt.yaml", stem.display()));
            let meta = serde_json::json!({
                "cwd": std::env::current_dir().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
                "src": absolute(source),
                "out": absolute(out),
            });
            let _ = std::fs::write(format!("{}.meta.json", stem.display()), meta.to_string());
        }
    }
    if links {
        extra.push("-Wl,--build-id".into());
        match spec.kind {
            Kind::Asan => {
                // A command that also compiles has the flag already, from above.
                if !compiles {
                    extra.extend(asan_flags(&asan_sanitizers(&checks, Some(args)), &checks, false));
                }
                // C++ objects with the `vptr` check need a part of the runtime that clang
                // leaves out of a link through the C driver. Such a link names the C++
                // library itself; a C program must not get that part, which needs it.
                if mode != "c++" && !args.iter().any(|a| a == "-shared") && names_cxx_library(args) {
                    extra.push("-fsanitize-link-c++-runtime".into());
                }
            }
            Kind::Tsan => extra.push("-fsanitize=thread".into()),
            Kind::Cov => extra.push("-fprofile-instr-generate".into()),
            Kind::Lto => {
                extra.extend(["-flto".to_string(), "-fuse-ld=lld".to_string(), "-static".to_string()]);
                if let (false, Some(pass)) = (probe, env("ABYSS_PASS_PLUGIN")) {
                    extra.push(format!("-Wl,--load-pass-plugin={pass}"));
                }
                if spec.target == Target::Riscv64 {
                    // The link-time code generator starts from a bare target description and
                    // warns that the lp64d ABI needs the D extension; tell it the baseline.
                    extra.push("-Wl,-mllvm,-mattr=+d".into());
                }
            }
            Kind::Plain => {}
        }
    }

    // The plugin writes its fragment where this variable points; a probe gets none.
    if probe {
        std::env::remove_var("ABYSS_FRAGMENT_DIR");
    }
    let code = run(&real, args, &extra)?;
    if code != 0 || probe {
        return Ok(code);
    }

    let analysis = Analysis::from_env(env("ABYSS_ANALYZE").as_deref());
    if compiles && analysis != Analysis::Off {
        if let Some(dir) = &fragments {
            for source in &inv.sources {
                analyze(&real, args, &targets, source, &inv, dir, plugin.as_deref(), analysis);
            }
        }
    }
    if links {
        if let Some(log) = env("ABYSS_LINKS") {
            let out = absolute(inv.output.as_deref().unwrap_or("a.out"));
            let line = serde_json::json!({ "out": out }).to_string() + "\n";
            if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(log) {
                let _ = f.write_all(line.as_bytes());
            }
        }
    }
    Ok(0)
}

fn run(real: &str, args: &[String], extra: &[String]) -> Result<i32> {
    let status = Command::new(real).args(args).args(extra).status().with_context(|| format!("running {real}"))?;
    Ok(status.code().unwrap_or(1))
}

/// Analyse one source with the flags of its compile, in a compiler run of its own: the
/// clang static analyzer, which writes SARIF into the fragment directory, and abyss's own
/// checks, for which the plugin writes the bodies of the functions in the same run.
/// Failures are ignored: the build must not depend on any of it, and the object file
/// was made before this began.
#[allow(clippy::too_many_arguments)]
fn analyze(real: &str, args: &[String], targets: &[String], source: &str, inv: &Invocation, dir: &Path, plugin: Option<&str>, analysis: Analysis) {
    let mut filtered: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let drop_with_value = matches!(a, "-o" | "-MF" | "-MT" | "-MQ");
        let drop = drop_with_value
            || matches!(a, "-c" | "-S" | "-MD" | "-MMD" | "-MP" | "-MG")
            || a.starts_with("-flto")
            || a.starts_with("-Wl,")
            || (a.starts_with("-l") && a.len() > 2)
            || (a.starts_with("-o") && a.len() > 2 && !a.starts_with("-object"))
            || is_link_input(a)
            || (is_source(a) && a != source);
        if drop_with_value {
            i += 1;
        }
        if !drop {
            filtered.push(a.to_string());
        }
        i += 1;
    }
    // Without the plugin there is nothing for abyss's own checks to read.
    if analysis == Analysis::Quick && plugin.is_none() {
        return;
    }
    let key = format!("{}|{}", absolute(source), inv.output.as_deref().map(absolute).unwrap_or_default());
    let stem = dir.join(fnv_hex(key.as_bytes()));
    let bodies = stem.with_extension("bodies.jsonl");
    let _ = std::fs::remove_file(&bodies);
    let mut command = Command::new(real);
    // A compiler that stops here has nothing to say that anyone will read: no files of
    // its own about it in the temporary directory.
    command.args(&filtered).args(targets).arg("-fno-crash-diagnostics");
    if let Some(plugin) = plugin {
        // With this variable set the plugin writes the bodies, and only them.
        command.arg(format!("-fplugin={plugin}")).env("ABYSS_AST_OUT", &bodies);
    }
    let sarif = stem.with_extension("sarif");
    match analysis {
        Analysis::Full => command.args(["--analyze", "--analyzer-output", "sarif", "-o"]).arg(&sarif),
        _ => command.arg("-fsyntax-only"),
    };
    let finished = command.stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|status| status.success());
    if analysis == Analysis::Full {
        // An analyzer that did not finish found nothing, which is not the same as
        // finding that there is nothing: the report says which sources those are.
        let stopped = stem.with_extension("analyzer-stopped");
        if finished {
            let _ = std::fs::remove_file(&stopped);
        } else {
            let _ = std::fs::remove_file(&sarif);
            let _ = std::fs::write(&stopped, absolute(source));
        }
    }
    // The plugin writes the bodies before the analyzer starts: they are whole whatever
    // became of the analyzer.
    if plugin.is_some() && bodies.exists() {
        check_bodies(&bodies, &stem.with_extension("check.jsonl"));
    }
    let _ = std::fs::remove_file(&bodies);
}

/// Run abyss's own checks on the bodies the plugin wrote, in a process of their own:
/// whatever happens to it, the build goes on.
fn check_bodies(bodies: &Path, out: &Path) {
    let Ok(abyss) = std::env::current_exe() else { return };
    let _ = Command::new(abyss)
        .arg("check-bodies")
        .arg(bodies)
        .arg(out)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// `abyss check-bodies <bodies> <out>`: what [`check_bodies`] runs.
pub fn cmd_check_bodies(bodies: &Path, out: &Path) -> Result<i32> {
    let checked = abyss_check::check_file(bodies)?;
    abyss_check::write_findings(out, &checked)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn build_system_probes_are_recognized() {
        let real = classify(&v(&["-O2", "-c", "src/a.c", "-o", "a.o"]));
        assert!(!is_probe(&real, "/home/u/project/build"));
        // CMake: compiler identification and try_compile both run under CMakeFiles/.
        assert!(is_probe(&classify(&v(&["CMakeCCompilerId.c"])), "/p/build/CMakeFiles/4.3.3/CompilerIdC"));
        assert!(is_probe(&classify(&v(&["-c", "/usr/share/cmake/Modules/CMakeCCompilerABI.c", "-o", "x.o"])), "/p/build/CMakeFiles/CMakeScratch/TryCompile-ab12"));
        assert!(is_probe(&classify(&v(&["x.o", "-o", "cmTC_1234"])), "/p/build/CMakeFiles/CMakeScratch/TryCompile-ab12"));
        // autoconf
        assert!(is_probe(&classify(&v(&["-o", "conftest", "conftest.c"])), "/p"));
        assert!(!is_probe(&classify(&v(&["-c", "contest.c"])), "/p"));
    }

    #[test]
    fn only_cross_builds_get_target_flags() {
        let on_x86 = Some(Target::X86_64);
        let on_rv = Some(Target::Riscv64);
        let native = VariantSpec::parse_on("plain", on_x86).unwrap();
        assert!(target_flags(&native, on_x86, Some("/sys"), Some("/gcc")).is_empty());
        let cross = VariantSpec::parse_on("plain@riscv64", on_x86).unwrap();
        assert_eq!(
            target_flags(&cross, on_x86, Some("/sys"), Some("/gcc")),
            ["--target=riscv64-unknown-linux-gnu", "--sysroot=/sys", "--gcc-toolchain=/gcc"]
        );
        // The same RISC-V program built on a RISC-V machine is a plain native build.
        let native_rv = VariantSpec::parse_on("asan", on_rv).unwrap();
        assert!(target_flags(&native_rv, on_rv, Some("/sys"), Some("/gcc")).is_empty());
    }

    #[test]
    fn classifies_compiles_and_links() {
        let c = classify(&v(&["-O2", "-c", "a.c", "-o", "build/a.o", "-I", "inc.h"]));
        assert_eq!(c.sources, ["a.c"]);
        assert!(c.compile_only && !c.has_link_inputs);
        assert_eq!(c.output.as_deref(), Some("build/a.o"));

        let l = classify(&v(&["a.o", "b.o", "-obin/prog", "-lm"]));
        assert!(l.sources.is_empty() && l.has_link_inputs && !l.compile_only);
        assert_eq!(l.output.as_deref(), Some("bin/prog"));

        let both = classify(&v(&["main.cpp", "util.cc", "-o", "prog"]));
        assert_eq!(both.sources.len(), 2);
        assert!(!both.compile_only);

        let info = classify(&v(&["--version"]));
        assert!(info.sources.is_empty() && !info.has_link_inputs);

        let so = classify(&v(&["-shared", "x.o", "libz.so.1", "-o", "liby.so"]));
        assert!(so.has_link_inputs);
    }

    #[test]
    fn checks_are_given_by_name() {
        assert!(parse_checks(&[]).unwrap().is_empty());
        // In the order abyss lists them, each once, however they were given.
        let got = parse_checks(&v(&["implicit-conversion,vptr", " pointer-compare ", "vptr"])).unwrap();
        assert_eq!(got, ["vptr", "pointer-compare", "implicit-conversion"]);
        let error = parse_checks(&v(&["memory"])).unwrap_err().to_string();
        assert!(error.contains("unknown check `memory`") && error.contains("float-divide-by-zero"), "{error}");
        // Every check on request is either a name for -fsanitize= or has a flag of its own.
        for (name, _) in CHECKS {
            assert!(ASAN_ON_REQUEST.contains(&name) || ["vptr", "auto-var-init"].contains(&name), "{name}");
        }
    }

    #[test]
    fn the_asan_variant_checks_more_than_address_and_undefined() {
        let asan = VariantSpec::parse_on("asan", Some(Target::X86_64)).unwrap();
        assert_eq!(
            variant_compile_flags(&asan, &[], None),
            [
                "-g",
                "-fno-omit-frame-pointer",
                "-fstack-size-section",
                "-fsanitize=address,undefined,local-bounds,nullability,vptr",
                "-fno-sanitize-trap=local-bounds",
                "-fsanitize-recover=local-bounds",
                "-fno-optimize-sibling-calls",
            ]
        );
        let asked = v(&["pointer-compare", "float-divide-by-zero", "auto-var-init"]);
        let flags = variant_compile_flags(&asan, &asked, None);
        let names = "-fsanitize=address,undefined,local-bounds,nullability,vptr,pointer-compare,float-divide-by-zero";
        assert!(flags.iter().any(|f| f == names), "{flags:?}");
        assert_eq!(flags.last().map(String::as_str), Some("-ftrivial-auto-var-init=pattern"));
        // The other variants are what they were.
        let tsan = VariantSpec::parse_on("tsan", Some(Target::X86_64)).unwrap();
        assert_eq!(variant_compile_flags(&tsan, &[], None).last().map(String::as_str), Some("-fsanitize=thread"));
    }

    #[test]
    fn the_type_check_of_objects_is_left_out_where_it_cannot_work() {
        let names = |checks: &[&str], args: &[&str]| asan_sanitizers(&v(checks), Some(&v(args))).join(",");
        let all = "address,undefined,local-bounds,nullability,vptr";
        let without = "address,undefined,local-bounds,nullability";
        assert_eq!(names(&[], &["-O2", "-c", "a.cc"]), all);
        // clang refuses the check without run-time type information; the last flag decides.
        assert_eq!(names(&[], &["-fno-rtti", "-c", "a.cc"]), without);
        assert_eq!(names(&[], &["-fno-rtti", "-frtti", "-c", "a.cc"]), all);
        assert_eq!(names(&["vptr"], &["-fno-rtti", "-c", "a.cc"]), without);
        // Code for a shared library gets it only when it is asked for by name.
        assert_eq!(names(&[], &["-fPIC", "-c", "a.cc"]), without);
        assert_eq!(names(&[], &["-shared", "a.o", "-o", "liba.so"]), without);
        assert_eq!(names(&[], &["-fPIC", "-fPIE", "-c", "a.cc"]), all);
        assert_eq!(names(&["vptr"], &["-fPIC", "-c", "a.cc"]), all);
        // What the project switches off stays off; the variant itself does not.
        assert_eq!(names(&[], &["-fno-sanitize=vptr,local-bounds", "-c", "a.cc"]), "address,undefined,nullability");
        assert_eq!(names(&[], &["-fno-sanitize=address,undefined", "-c", "a.c"]), all);
        // Without its own check, nothing is said about how local-bounds reports.
        let flags = asan_flags(&v(&["address", "undefined"]), &[], true);
        assert_eq!(flags, ["-fsanitize=address,undefined", "-fno-optimize-sibling-calls"]);
        assert_eq!(asan_flags(&v(&["address", "undefined", "vptr"]), &[], false), ["-fsanitize=address,undefined,vptr"]);
    }

    #[test]
    fn a_link_that_names_the_cxx_library_is_recognized() {
        assert!(names_cxx_library(&v(&["main.o", "libfoo.a", "-lstdc++", "-o", "prog"])));
        assert!(names_cxx_library(&v(&["main.o", "-l", "c++", "-lc++abi"])));
        assert!(names_cxx_library(&v(&["main.o", "-l:libstdc++.a"])));
        assert!(names_cxx_library(&v(&["main.o", "/usr/lib/libstdc++.so.6"])));
        assert!(names_cxx_library(&v(&["main.o", "-lsupc++"])));
        assert!(!names_cxx_library(&v(&["main.o", "-lm", "-lc", "-lcrypto", "-o", "prog"])));
        assert!(!names_cxx_library(&v(&["main.o", "-L/opt/libc++/lib", "-o", "c++-prog"])));
        assert!(!names_cxx_library(&v(&["main.o", "-l:libm.a", "libcxxrt-user.a"])));
    }
}
