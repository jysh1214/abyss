//! `abyss build` and the compiler wrapper it puts in front of clang.
//!
//! `abyss build -- <command>` runs the project's own build with CC/CXX (and the first
//! PATH entry) pointing at shims that call `abyss cc`. The wrapper adds the flags a
//! variant needs, loads the plugin, optionally runs the static analyzer on each source,
//! and notes every link step so the produced binaries can be indexed afterwards.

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

/// Flags abyss adds to every compile of a variant (shown in `abyss status`).
pub fn variant_compile_flags(spec: &VariantSpec) -> Vec<String> {
    let mut flags: Vec<String> = vec!["-g".into(), "-fno-omit-frame-pointer".into(), "-fstack-size-section".into()];
    match spec.kind {
        Kind::Plain => flags.push("-fsave-optimization-record".into()),
        Kind::Asan => {
            flags.push("-fsanitize=address,undefined".into());
            flags.push("-fno-optimize-sibling-calls".into());
        }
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

pub struct BuildOptions {
    pub variant: String,
    pub revision: Option<String>,
    pub analyze: bool,
    pub command: Vec<String>,
}

pub fn cmd_build(project: &Project, opts: &BuildOptions) -> Result<i32> {
    if opts.command.is_empty() {
        bail!("nothing to run; usage: abyss build [-V variant] -- <build command>");
    }
    let spec = VariantSpec::parse(&opts.variant)?;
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
    let analyze = opts.analyze && spec.kind == Kind::Plain;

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
        .env("ABYSS_ANALYZE", if analyze { "1" } else { "0" })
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
    let summary = record_build(project, &spec, &revision, &tc, &outputs)?;
    print!("{summary}");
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

/// Index binaries and fragments of one variant and describe the result.
pub fn record_build(project: &Project, spec: &VariantSpec, revision: &str, tc: &Toolchain, outputs: &[PathBuf]) -> Result<String> {
    let db = project.open_db()?;
    let revision_id = db.ensure_revision(revision)?;
    let flags = variant_compile_flags(spec).join(" ");
    let variant_id = db.ensure_variant(revision_id, &spec.name, spec.kind.name(), spec.target.name(), &flags)?;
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

    let mut extra: Vec<String> = targets.clone();
    if compiles {
        let mut flags = variant_compile_flags(&spec);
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
            Kind::Asan => extra.push("-fsanitize=address,undefined".into()),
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

    if compiles && env("ABYSS_ANALYZE").as_deref() == Some("1") {
        if let Some(dir) = &fragments {
            for source in &inv.sources {
                analyze(&real, args, &targets, source, &inv, dir);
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

/// Run the clang static analyzer on one source with the flags of its compile, writing
/// SARIF into the fragment directory. Failures are ignored: the build must not depend
/// on the analyzer.
fn analyze(real: &str, args: &[String], targets: &[String], source: &str, inv: &Invocation, dir: &Path) {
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
    let key = format!("{}|{}", absolute(source), inv.output.as_deref().map(absolute).unwrap_or_default());
    let out = dir.join(format!("{}.sarif", fnv_hex(key.as_bytes())));
    let _ = Command::new(real)
        .args(&filtered)
        .args(targets)
        .args(["--analyze", "--analyzer-output", "sarif", "-o"])
        .arg(&out)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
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
}
