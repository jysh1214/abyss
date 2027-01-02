//! `abyss run`: execute a program under GDB and store the outcome as a run.

use crate::out::Out;
use crate::toolchain;
use abyss_db::project::{Project, Target, VariantSpec};
use abyss_db::rusqlite::params;
use abyss_db::views::{self, Scope};
use abyss_db::{int, now, text, Db};
use abyss_gdb::run::{Launcher, ProbeSpec, RunOutcome, RunRequest};
use abyss_gdb::{Serve, Served};
use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct RunArgs {
    pub revision: Option<String>,
    pub variant: Option<String>,
    pub probes: Vec<String>,
    /// What `--syscall` was given, one entry for each time.
    pub syscalls: Vec<String>,
    pub timeout: f64,
    pub max_hits: usize,
    pub env: Vec<String>,
    pub stdin: Option<PathBuf>,
    pub serve: ServeOpts,
    pub command: Vec<String>,
}

const SERVING: &str = "Long-running programs (daemons, servers)";

/// Options for a program that does not end by itself. Shared by `run` and `prof record`.
#[derive(clap::Args, Debug, Clone, Default)]
pub struct ServeOpts {
    /// Let the program run this many seconds, then ask it to stop
    #[arg(long = "for", value_name = "SECONDS", help_heading = SERVING)]
    pub for_secs: Option<f64>,
    /// Run this shell command while the program runs, then ask the program to stop
    #[arg(long = "while", value_name = "COMMAND", help_heading = SERVING)]
    pub while_cmd: Option<String>,
    /// The program is ready once this local TCP port accepts connections
    #[arg(long, value_name = "PORT", help_heading = SERVING)]
    pub ready_port: Option<u16>,
    /// Without --ready-port, it counts as ready after this many seconds [default: 1]
    #[arg(long, value_name = "SECONDS", help_heading = SERVING)]
    pub ready_after: Option<f64>,
    /// Signal that asks the program to stop: TERM, INT, HUP, QUIT, USR1, USR2 [default: TERM]
    #[arg(long, value_name = "SIGNAL", help_heading = SERVING)]
    pub stop_signal: Option<String>,
    /// Seconds the program gets to end after that signal [default: 10]
    #[arg(long, value_name = "SECONDS", help_heading = SERVING)]
    pub stop_grace: Option<f64>,
}

impl ServeOpts {
    /// True when the program is to be served: `--for` or `--while` was given.
    pub fn is_set(&self) -> bool {
        self.for_secs.is_some() || self.while_cmd.is_some()
    }

    /// The first option given that only adjusts how a program is served.
    pub fn adjustment(&self) -> Option<&'static str> {
        [
            (self.ready_port.is_some(), "--ready-port"),
            (self.ready_after.is_some(), "--ready-after"),
            (self.stop_signal.is_some(), "--stop-signal"),
            (self.stop_grace.is_some(), "--stop-grace"),
        ]
        .into_iter()
        .find(|(given, _)| *given)
        .map(|(_, flag)| flag)
    }

    /// The schedule these options describe, or `None` for a program that ends by itself.
    /// `timeout` is the most a `--while` command may take when there is no `--for`.
    pub fn to_serve(&self, timeout: f64) -> Result<Option<Serve>> {
        if !self.is_set() {
            if let Some(flag) = self.adjustment() {
                bail!("{flag} is for a long-running program: add --for <seconds> or --while <command>");
            }
            return Ok(None);
        }
        let seconds = |value: f64, flag: &str| -> Result<Duration> {
            if !value.is_finite() || value < 0.0 {
                bail!("{flag} expects a number of seconds, got {value}");
            }
            Ok(Duration::from_secs_f64(value))
        };
        let (limit, flag) = match self.for_secs {
            Some(secs) => (seconds(secs, "--for")?, "--for"),
            None => (seconds(timeout, "--timeout")?, "--timeout"),
        };
        if let Some(command) = &self.while_cmd {
            if command.trim().is_empty() {
                bail!("--while expects a shell command");
            }
        }
        // The port is the sign that this program is ready, so it must not be open yet:
        // the client would be talking to whatever else is listening there.
        if let Some(port) = self.ready_port {
            if abyss_gdb::serve::port_open(port) {
                bail!(
                    "port {port} already accepts connections before the program has started; something else is \
                     listening there (an earlier instance of the program?)"
                );
            }
        }
        let mut serve = Serve::new(Some(limit), self.while_cmd.clone());
        serve.limit_flag = flag.to_string();
        serve.ready_port = self.ready_port;
        if let Some(secs) = self.ready_after {
            serve.ready_after = seconds(secs, "--ready-after")?;
        }
        if let Some(secs) = self.stop_grace {
            serve.grace = seconds(secs, "--stop-grace")?;
        }
        match &self.stop_signal {
            Some(name) => serve.with_stop_signal(name).map(Some),
            None => Ok(Some(serve)),
        }
    }
}

/// One line per thing worth knowing about how a program was served: for how long, and
/// what the client command did.
pub fn served_lines(served: &Served) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(client) = &served.client {
        let secs = client.duration_ms as f64 / 1000.0;
        lines.push(match (client.cut_short, client.exit_code) {
            (true, _) => format!("client `{}`: stopped after {secs:.1}s, before it finished", client.command),
            (false, Some(code)) => format!("client `{}`: exit status {code} after {secs:.1}s", client.command),
            (false, None) => format!("client `{}`: ended by a signal after {secs:.1}s", client.command),
        });
    }
    lines
}

pub fn served_json(served: Option<&Served>) -> serde_json::Value {
    let Some(served) = served else { return serde_json::Value::Null };
    serde_json::json!({
        "ready_ms": served.ready_ms,
        "served_ms": served.served_ms(),
        "stop_signal": served.stop_signal,
        "ignored_stop": served.ignored_stop,
        "client": served.client.as_ref().map(|c| serde_json::json!({
            "command": c.command,
            "exit_code": c.exit_code,
            "duration_ms": c.duration_ms,
            "cut_short": c.cut_short,
            "stdout_tail": c.stdout_tail,
            "stderr_tail": c.stderr_tail,
        })),
    })
}

/// The part of a stored run's note that says how it was served.
pub fn served_note(served: Option<&Served>) -> String {
    let Some(served) = served else { return String::new() };
    let mut parts = Vec::new();
    if let Some(ms) = served.served_ms() {
        parts.push(format!("served {:.1}s until {}", ms as f64 / 1000.0, served.stop_signal));
    }
    parts.extend(served_lines(served));
    if parts.is_empty() {
        String::new()
    } else {
        format!("{}; ", parts.join("; "))
    }
}

/// Print the tails of the client command's output.
pub fn print_client_output(served: Option<&Served>) {
    let Some(client) = served.and_then(|s| s.client.as_ref()) else { return };
    for (name, textv) in [("client stdout", &client.stdout_tail), ("client stderr", &client.stderr_tail)] {
        let lines: Vec<&str> = textv.lines().collect();
        if lines.is_empty() {
            continue;
        }
        let shown = 8usize;
        println!("\n[{name}{}]", if lines.len() > shown { format!(", last {shown} lines") } else { String::new() });
        for line in lines.iter().skip(lines.len().saturating_sub(shown)) {
            println!("  {}", abyss_gdb::mi::clip(line, 200));
        }
    }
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
                keep_sources(db);
            }
            return Ok(Resolved { scope, binary_id, program: given, real_path: path });
        }
        // Not indexed yet: put it in the requested variant (default plain).
        let spec = VariantSpec::parse(variant.unwrap_or("plain"))?;
        let label = toolchain::revision_label(&project.root, revision);
        let revision_id = db.ensure_revision(&label)?;
        let variant_id = db.ensure_variant(revision_id, &spec.name, spec.kind.name(), spec.target.name(), "")?;
        let stats = abyss_index::index_binary(db, Some(variant_id), &path)?;
        keep_sources(db);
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

/// Copy the source files the report names into the report directory, so that a copy of
/// `.abyss` can be read where the sources are not. Called after anything that may have
/// added files to the report; failing to copy never fails the command.
pub fn keep_sources(db: &Db) {
    let Some(places) = abyss_db::relocate::Places::of_report(db) else { return };
    if let Err(e) = places.keep_sources(db) {
        eprintln!("abyss: could not keep copies of the sources in the report directory: {e:#}");
    }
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
    // Findings may name files the report did not know yet.
    keep_sources(db);
    Ok(run_id)
}

pub fn cmd_run(project: &Project, out: &Out, args: &RunArgs) -> Result<()> {
    if args.command.is_empty() {
        bail!("nothing to run; usage: abyss run [-V variant] [--probe 'file.c:42: expr, expr'] -- <program> [args]");
    }
    let db = project.open_db()?;
    let resolved = resolve_program(project, &db, args.revision.as_deref(), args.variant.as_deref(), &args.command[0])?;
    let mut probes: Vec<ProbeSpec> = args.probes.iter().map(|p| ProbeSpec::parse(p)).collect::<Result<_>>()?;
    for names in &args.syscalls {
        probes.push(ProbeSpec::syscalls(names)?);
    }
    let env: Vec<(String, String)> = args
        .env
        .iter()
        .map(|e| e.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).ok_or_else(|| anyhow!("--env expects NAME=value, got `{e}`")))
        .collect::<Result<_>>()?;
    let cwd = std::env::current_dir()?;
    let scratch = scratch_dir(project, "run");
    let covered = resolved.scope.kind == "cov";
    let mut env = env;
    if covered && !env.iter().any(|(name, _)| name == "LLVM_PROFILE_FILE") {
        env.push(crate::cov::profile_env(&scratch));
    }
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
        serve: args.serve.to_serve(args.timeout)?,
        // LeakSanitizer is part of AddressSanitizer, and needs the machine's own ptrace.
        leaks: resolved.scope.kind == "asan" && !is_foreign(&resolved.scope),
    };
    let started = now();
    let mut outcome = abyss_gdb::record_run(&request).context("running under gdb")?;
    let mut argv = vec![resolved.program.to_string_lossy().to_string()];
    argv.extend(args.command[1..].iter().cloned());
    let note = Some(format!("{}full output in {}", served_note(outcome.served.as_ref()), project.short(&scratch.to_string_lossy())));
    let run_id = store_run(&db, &resolved.scope, resolved.binary_id, "gdb", &argv, &cwd, started, &outcome, note)?;
    let coverage = if covered {
        match crate::cov::ingest(project, &db, &resolved.scope, run_id, &resolved.real_path, &scratch) {
            Ok(Some(totals)) => {
                keep_sources(&db);
                Some(totals)
            }
            Ok(None) => {
                outcome.notes.push("the program wrote no coverage data (was it built through `abyss build -V cov`?)".into());
                None
            }
            Err(e) => {
                outcome.notes.push(format!("coverage of this run could not be read: {e:#}"));
                None
            }
        }
    } else {
        None
    };
    report(project, &db, out, run_id, &resolved.scope, &outcome, coverage.as_ref())
}

/// How a served program ended, for the first line of the report.
pub fn stopped_text(outcome: &RunOutcome) -> String {
    let served = outcome.served.as_ref();
    let signal = served.map(|s| s.stop_signal.clone()).unwrap_or_else(|| "a signal".into());
    let how = match outcome.exit_code {
        Some(code) => format!("exit status {code}"),
        None => "ended by the signal".to_string(),
    };
    match served.and_then(|s| s.served_ms()) {
        Some(ms) => format!("served {:.1}s, then stopped with {signal} ({how})", ms as f64 / 1000.0),
        None => format!("stopped with {signal} ({how})"),
    }
}

fn report(
    project: &Project,
    db: &Db,
    out: &Out,
    run_id: i64,
    scope: &Scope,
    outcome: &RunOutcome,
    coverage: Option<&crate::cov::Totals>,
) -> Result<()> {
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
                "served": served_json(outcome.served.as_ref()),
                "coverage": coverage.map(|c| serde_json::json!({
                    "lines": c.lines, "lines_hit": c.lines_hit,
                    "functions": c.functions, "functions_hit": c.functions_hit,
                    "branches": c.branches, "branches_hit": c.branches_hit,
                })),
            })
        );
        return Ok(());
    }
    let result = match outcome.status.as_str() {
        "exited" => match outcome.exit_code {
            Some(code) => format!("exited with status {code}"),
            None => "exited".to_string(),
        },
        "signaled" => format!("killed by {}", outcome.signal.clone().unwrap_or_else(|| "a signal".into())),
        "sanitizer" => "stopped by a sanitizer report".to_string(),
        "timeout" if outcome.served.as_ref().is_some_and(|s| s.ignored_stop) => "did not stop when asked to".to_string(),
        "timeout" => "did not finish before the timeout".to_string(),
        "stopped" => stopped_text(outcome),
        other => other.to_string(),
    };
    println!("run {run_id} ({}): {result}, {:.2}s", scope.variant, outcome.duration_ms as f64 / 1000.0);
    for line in outcome.served.as_ref().map(served_lines).unwrap_or_default() {
        println!("  {line}");
    }
    for note in &outcome.notes {
        println!("  note: {note}");
    }
    if let Some(c) = coverage {
        println!("  coverage: {}", c.text());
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
            // A system call is read whole or not at all: its arguments are the point.
            let width = if probe.spec.syscalls.is_some() { 110 } else { 48 };
            for line in table.render(width).lines() {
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
    print_client_output(outcome.served.as_ref());
    if !findings.is_empty() {
        let first = findings.rows[0][0].show();
        println!("\nnext: abyss finding {first}   (stacks and locals)");
    }
    if coverage.is_some() {
        println!("\nnext: abyss cov   (by file)   |   abyss cov fn --missed   |   abyss cov lines <function or file>");
    }
    if outcome.status == "timeout" && outcome.served.is_none() {
        println!(
            "hint: if this program is meant to keep running (a daemon, a server), serve it instead of waiting for it \
             to end: abyss run --for <seconds> -- <program>, or --while <command> to run a client against it"
        );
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
