//! `abyss run`: execute a program under GDB and store the outcome as a run.

use crate::out::Out;
use crate::toolchain;
use abyss_db::project::{Project, Target, VariantSpec};
use abyss_db::rusqlite::params;
use abyss_db::views::{self, Scope};
use abyss_db::{int, now, text, Db};
use abyss_gdb::run::{Launcher, ProbeSpec, RunOutcome, RunRequest};
use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct RunArgs {
    pub revision: Option<String>,
    pub variant: Option<String>,
    pub probes: Vec<String>,
    pub timeout: f64,
    pub max_hits: usize,
    pub env: Vec<String>,
    pub stdin: Option<PathBuf>,
    pub command: Vec<String>,
}

pub struct Resolved {
    pub scope: Scope,
    pub binary_id: i64,
    /// What to execute: the path as the user gave it, made absolute but with symbolic
    /// links left alone. A program started through a link must see the link's name and
    /// location (its `argv[0]`, files it looks for next to itself), not the link's target.
    pub program: PathBuf,
    /// The file that path leads to, with symbolic links resolved. This is the name the
    /// binary has in the report and the name the kernel gives it (perf, /proc maps), so
    /// index lookups and profile module matching use this one, never `program`.
    pub real_path: PathBuf,
}

/// Work out which indexed binary a command line refers to.
///
/// * An existing file that is already indexed selects its own variant (so
///   `abyss run -- .abyss/variants/asan/build/demo` needs no `-V asan`).
/// * An existing file that is not indexed is indexed into the chosen variant.
/// * Anything else is matched against the chosen variant's binaries by name.
pub fn resolve_program(project: &Project, db: &Db, revision: Option<&str>, variant: Option<&str>, program: &str) -> Result<Resolved> {
    let as_path = Path::new(program);
    if as_path.is_file() {
        let path = as_path.canonicalize()?;
        let given = std::path::absolute(as_path)?;
        let path_text = path.to_string_lossy().to_string();
        let image = abyss_elf::Image::load(&path)?;
        let known = db.query(
            "SELECT b.id, b.build_id, v.name, r.label FROM binary b JOIN variant v ON v.id = b.variant_id
             JOIN revision r ON r.id = v.revision_id WHERE b.path = ?1 ORDER BY r.id DESC, b.id DESC",
            &[text(path_text.clone())],
        )?;
        let pick = known.rows.iter().find(|r| {
            revision.map(|want| r[3].show() == want).unwrap_or(true) && variant.map(|want| r[2].show() == want).unwrap_or(true)
        });
        if let Some(row) = pick {
            let scope = views::resolve_scope(db, Some(&row[3].show()), Some(&row[2].show()))?;
            let mut binary_id = row[0].as_i64().unwrap_or(0);
            if row[1].show() != image.build_id {
                eprintln!("abyss: {} changed since it was indexed; indexing it again", project.short(&path_text));
                binary_id = abyss_index::index_binary(db, Some(scope.variant_id), &path)?.binary_id;
            }
            return Ok(Resolved { scope, binary_id, program: given, real_path: path });
        }
        // Not indexed yet: put it in the requested variant (default plain).
        let spec = VariantSpec::parse(variant.unwrap_or("plain"))?;
        let label = toolchain::revision_label(&project.root, revision);
        let revision_id = db.ensure_revision(&label)?;
        let variant_id = db.ensure_variant(revision_id, &spec.name, spec.kind.name(), spec.target.name(), "")?;
        let stats = abyss_index::index_binary(db, Some(variant_id), &path)?;
        let scope = views::resolve_scope(db, Some(&label), Some(&spec.name))?;
        return Ok(Resolved { scope, binary_id: stats.binary_id, program: given, real_path: path });
    }
    let scope = views::resolve_scope(db, revision, variant)?;
    let binary = views::resolve_binary(db, &scope, Some(program)).map_err(|_| {
        anyhow!(
            "`{program}` is neither a file nor the name of a binary built for variant `{}` (see `abyss bins`)",
            scope.variant
        )
    })?;
    if !Path::new(&binary.path).is_file() {
        bail!("{} no longer exists; rebuild the variant", binary.path);
    }
    // Named rather than given as a path: the indexed file is the only path there is.
    let path = PathBuf::from(binary.path);
    Ok(Resolved { scope, binary_id: binary.id, program: path.clone(), real_path: path })
}

/// True when programs of this variant cannot run directly on this machine.
pub fn is_foreign(scope: &Scope) -> bool {
    Target::host().map(|host| host.name() != scope.target).unwrap_or(true)
}

/// How to start a program of this variant: directly under GDB when it is built for this
/// machine's architecture, otherwise in an emulator that GDB attaches to.
pub fn launcher_for(project: &Project, scope: &Scope) -> Result<Launcher> {
    if !is_foreign(scope) {
        return Ok(Launcher::Native);
    }
    if scope.target != Target::Riscv64.name() {
        bail!(
            "variant `{}` is built for {}, which this {} machine cannot run (only riscv64 programs have an emulator setup)",
            scope.variant,
            scope.target,
            std::env::consts::ARCH
        );
    }
    let config = project.config();
    let qemu = config.qemu_riscv64.ok_or_else(|| {
        anyhow!("running a riscv64 program on this host needs qemu-riscv64; run `abyss init --qemu-riscv64 <path>`")
    })?;
    Ok(Launcher::Qemu { qemu, sysroot: config.riscv_sysroot })
}

pub fn scratch_dir(project: &Project, tag: &str) -> PathBuf {
    project.runs_dir().join(format!("{tag}-{}-{}", now(), std::process::id()))
}

pub fn symbolizer(project: &Project) -> Option<String> {
    let tc = toolchain::resolve(project).ok()?;
    let path = tc.bin.join("llvm-symbolizer");
    path.is_file().then(|| path.to_string_lossy().to_string())
}

/// Store a run and everything observed during it. Returns the run id.
pub fn store_run(
    db: &Db,
    scope: &Scope,
    binary_id: i64,
    kind: &str,
    argv: &[String],
    cwd: &Path,
    started: i64,
    outcome: &RunOutcome,
    note: Option<String>,
) -> Result<i64> {
    let build_id = db.scalar_text("SELECT build_id FROM binary WHERE id = ?1", &[int(binary_id)])?;
    let tx = db.conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO run(variant_id, binary_id, build_id, kind, argv, cwd, started_at, duration_ms, status,
                         exit_code, signal, stdout_tail, stderr_tail, note)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            scope.variant_id,
            binary_id,
            build_id,
            kind,
            serde_json::to_string(argv)?,
            cwd.to_string_lossy(),
            started,
            outcome.duration_ms as i64,
            outcome.status,
            outcome.exit_code,
            outcome.signal,
            outcome.stdout_tail,
            outcome.stderr_tail,
            note
        ],
    )?;
    let run_id = tx.last_insert_rowid();
    for probe in &outcome.probes {
        tx.execute(
            "INSERT INTO probe(run_id, location, exprs, hits, truncated) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run_id,
                match &probe.spec.condition {
                    Some(c) => format!("{} if {c}", probe.spec.location),
                    None => probe.spec.location.clone(),
                },
                serde_json::to_string(&probe.spec.exprs)?,
                probe.total_hits as i64,
                probe.truncated
            ],
        )?;
        let probe_id = tx.last_insert_rowid();
        let mut insert = tx.prepare("INSERT INTO probe_hit(probe_id, seq, thread, vals) VALUES (?1, ?2, ?3, ?4)")?;
        for (seq, hit) in probe.hits.iter().enumerate() {
            insert.execute(params![probe_id, seq as i64 + 1, hit.thread, serde_json::to_string(&hit.values)?])?;
        }
    }
    tx.commit()?;

    for finding in &outcome.findings {
        let mut f = finding.clone();
        f.variant_id = Some(scope.variant_id);
        f.run_id = Some(run_id);
        db.add_finding(&f)?;
    }

    // Modules: the executable itself, then every shared library GDB saw. Libraries are
    // indexed once per build id, so any address seen in this run maps to one binary.
    let main_elf = db.scalar_i64("SELECT addr FROM function WHERE binary_id = ?1 AND name = 'main'", &[int(binary_id)])?;
    let exe_path = db.scalar_text("SELECT path FROM binary WHERE id = ?1", &[int(binary_id)])?.unwrap_or_default();
    let exe_base = match (outcome.main_addr, main_elf) {
        (Some(runtime), Some(elf)) => runtime.wrapping_sub(elf as u64),
        _ => 0,
    };
    db.conn.execute(
        "INSERT INTO run_module(run_id, binary_id, path, base) VALUES (?1, ?2, ?3, ?4)",
        params![run_id, binary_id, exe_path, exe_base as i64],
    )?;
    for module in &outcome.modules {
        let path = Path::new(&module.path);
        if !path.is_file() {
            continue;
        }
        let Ok(image) = abyss_elf::Image::load(path) else { continue };
        let lib_id = abyss_index::index_binary(db, None, path).ok().map(|s| s.binary_id);
        db.conn.execute(
            "INSERT INTO run_module(run_id, binary_id, path, base) VALUES (?1, ?2, ?3, ?4)",
            params![run_id, lib_id, module.path, image.bias_from_range_start(module.range_start) as i64],
        )?;
    }
    Ok(run_id)
}

pub fn cmd_run(project: &Project, out: &Out, args: &RunArgs) -> Result<()> {
    if args.command.is_empty() {
        bail!("nothing to run; usage: abyss run [-V variant] [--probe 'file.c:42: expr, expr'] -- <program> [args]");
    }
    let db = project.open_db()?;
    let resolved = resolve_program(project, &db, args.revision.as_deref(), args.variant.as_deref(), &args.command[0])?;
    let probes: Vec<ProbeSpec> = args.probes.iter().map(|p| ProbeSpec::parse(p)).collect::<Result<_>>()?;
    let env: Vec<(String, String)> = args
        .env
        .iter()
        .map(|e| e.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).ok_or_else(|| anyhow!("--env expects NAME=value, got `{e}`")))
        .collect::<Result<_>>()?;
    let cwd = std::env::current_dir()?;
    let scratch = scratch_dir(project, "run");
    let request = RunRequest {
        gdb: project.config().gdb.unwrap_or_else(|| "gdb".into()),
        program: resolved.program.clone(),
        args: args.command[1..].to_vec(),
        cwd: cwd.clone(),
        env,
        probes,
        max_hits: args.max_hits,
        timeout: Duration::from_secs_f64(args.timeout.max(0.1)),
        launcher: launcher_for(project, &resolved.scope)?,
        scratch: scratch.clone(),
        symbolizer: symbolizer(project),
        stdin: args.stdin.clone(),
    };
    let started = now();
    let outcome = abyss_gdb::record_run(&request).context("running under gdb")?;
    let mut argv = vec![resolved.program.to_string_lossy().to_string()];
    argv.extend(args.command[1..].iter().cloned());
    let note = Some(format!("full output in {}", project.short(&scratch.to_string_lossy())));
    let run_id = store_run(&db, &resolved.scope, resolved.binary_id, "gdb", &argv, &cwd, started, &outcome, note)?;
    report(project, &db, out, run_id, &resolved.scope, &outcome)
}

fn report(project: &Project, db: &Db, out: &Out, run_id: i64, scope: &Scope, outcome: &RunOutcome) -> Result<()> {
    let findings = db.query(
        "SELECT x.id, x.facet, x.rule, x.function, fl.path || ':' || x.line AS loc, x.message
         FROM finding x LEFT JOIN file fl ON fl.id = x.file_id WHERE x.run_id = ?1 ORDER BY x.id",
        &[int(run_id)],
    )?;
    let probes = db.query("SELECT id, location, exprs, hits, truncated FROM probe WHERE run_id = ?1 ORDER BY id", &[int(run_id)])?;
    if out.json {
        println!(
            "{}",
            serde_json::json!({
                "run": run_id,
                "variant": scope.variant,
                "status": outcome.status,
                "exit_code": outcome.exit_code,
                "signal": outcome.signal,
                "duration_ms": outcome.duration_ms,
                "findings": findings.to_json()["rows"],
                "probes": probes.to_json()["rows"],
                "stdout_tail": outcome.stdout_tail,
                "stderr_tail": outcome.stderr_tail,
                "notes": outcome.notes,
            })
        );
        return Ok(());
    }
    let result = match outcome.status.as_str() {
        "exited" => format!("exited with status {}", outcome.exit_code.unwrap_or(0)),
        "signaled" => format!("killed by {}", outcome.signal.clone().unwrap_or_else(|| "a signal".into())),
        "sanitizer" => "stopped by a sanitizer report".to_string(),
        "timeout" => "did not finish before the timeout".to_string(),
        other => other.to_string(),
    };
    println!("run {run_id} ({}): {result}, {:.2}s", scope.variant, outcome.duration_ms as f64 / 1000.0);
    for note in &outcome.notes {
        println!("  note: {note}");
    }
    if !findings.is_empty() {
        println!("\n[findings]");
        let mut t = findings.clone();
        for row in &mut t.rows {
            for cell in row.iter_mut() {
                if let abyss_db::Cell::Text(s) = cell {
                    *s = out.short(s);
                }
            }
        }
        for line in t.render(90).lines() {
            println!("  {line}");
        }
    }
    for (row, probe) in probes.rows.iter().zip(outcome.probes.iter()) {
        let id = row[0].as_i64().unwrap_or(0);
        println!("\n[probe {id} at {}]", out.short(&row[1].show()));
        if let Some(error) = &probe.error {
            println!("  not placed: {error}");
            continue;
        }
        if probe.hits.is_empty() {
            println!("  never reached");
            continue;
        }
        println!(
            "  {} hits{}",
            probe.total_hits,
            if probe.truncated { format!(" (recorded the first {}; raise --max-hits for more)", probe.hits.len()) } else { String::new() }
        );
        if !probe.spec.exprs.is_empty() {
            let shown = 8usize;
            let mut cols = vec!["seq".to_string()];
            cols.extend(probe.spec.exprs.iter().cloned());
            let rows = probe
                .hits
                .iter()
                .enumerate()
                .take(shown)
                .map(|(i, h)| {
                    let mut cells = vec![abyss_db::Cell::Int(i as i64 + 1)];
                    cells.extend(h.values.iter().map(|v| abyss_db::Cell::Text(v.clone())));
                    cells
                })
                .collect();
            let table = abyss_db::Table { cols, rows, more: 0 };
            for line in table.render(48).lines() {
                println!("  {line}");
            }
            if probe.hits.len() > shown {
                println!("  … {} more recorded hits: abyss probe {id}", probe.hits.len() - shown);
            }
        }
    }
    for (name, textv) in [("stdout", &outcome.stdout_tail), ("stderr", &outcome.stderr_tail)] {
        let lines: Vec<&str> = textv.lines().collect();
        if lines.is_empty() {
            continue;
        }
        let shown = 12usize;
        println!("\n[{name}{}]", if lines.len() > shown { format!(", last {shown} lines") } else { String::new() });
        for line in lines.iter().skip(lines.len().saturating_sub(shown)) {
            println!("  {}", abyss_gdb::mi::clip(line, 200));
        }
    }
    if !findings.is_empty() {
        let first = findings.rows[0][0].show();
        println!("\nnext: abyss finding {first}   (stacks and locals)");
    }
    let crashed = outcome.findings.iter().any(|f| f.facet == "crash");
    if crashed && scope.kind == "plain" {
        println!(
            "hint: a crash shows where the damage was noticed, not where it was done. The asan variant reports the \
             first bad memory access: abyss build -V asan -- <build command>, then abyss run -V asan -- <program>"
        );
    }
    let _ = project;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small ELF executable for this machine, if the usual one exists.
    fn any_elf() -> Option<PathBuf> {
        ["/bin/true", "/usr/bin/true"].iter().map(PathBuf::from).find(|p| abyss_elf::Image::load(p).is_ok())
    }

    #[test]
    fn a_symlink_is_run_under_its_own_name_and_indexed_under_its_target() {
        let Some(elf) = any_elf() else { return };
        let dir = std::env::temp_dir().join(format!("abyss-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let dir = dir.canonicalize().unwrap();
        let real = dir.join("bin").join("tool-1.2");
        std::fs::copy(&elf, &real).unwrap();
        let link = dir.join("tool");
        std::os::unix::fs::symlink("bin/tool-1.2", &link).unwrap();

        let project = Project::find_or_create(Some(&dir)).unwrap();
        let db = project.open_db().unwrap();

        // Through the link: executed as the link, known in the report as the real file.
        let r = resolve_program(&project, &db, Some("r1"), None, link.to_str().unwrap()).unwrap();
        assert_eq!(r.program, link);
        assert_eq!(r.real_path, real);
        let stored = db.scalar_text("SELECT path FROM binary WHERE id = ?1", &[int(r.binary_id)]).unwrap().unwrap();
        assert_eq!(stored, real.to_string_lossy());

        // The link and its target are the same binary in the report, not two.
        let direct = resolve_program(&project, &db, Some("r1"), None, real.to_str().unwrap()).unwrap();
        assert_eq!(direct.binary_id, r.binary_id);
        assert_eq!(direct.program, real);

        // A path with `..` is made absolute but otherwise left as it was typed.
        let dotted = format!("{}/bin/../tool", dir.display());
        let d = resolve_program(&project, &db, Some("r1"), None, &dotted).unwrap();
        assert_eq!(d.program, PathBuf::from(&dotted));
        assert_eq!((d.real_path.clone(), d.binary_id), (real.clone(), r.binary_id));

        // By name there is no path from the user: the indexed file is run.
        let named = resolve_program(&project, &db, Some("r1"), None, "tool-1.2").unwrap();
        assert_eq!((named.program.clone(), named.real_path.clone()), (real.clone(), real.clone()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
