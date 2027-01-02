//! `abyss prof`: record sampling profiles and query them.

use crate::out::Out;
use crate::run::{launcher_for, resolve_program, scratch_dir, served_note, store_run, symbolizer};
use abyss_db::project::Project;
use abyss_db::views;
use abyss_db::{int, now, Db};
use abyss_gdb::run::{RunOutcome, RunRequest};
use abyss_prof::FrameLoc;
use anyhow::{anyhow, bail, Result};
use std::path::Path;
use std::time::Duration;

pub struct RecordArgs {
    pub revision: Option<String>,
    pub variant: Option<String>,
    /// perf | gdb | auto
    pub sampler: String,
    pub freq: u32,
    pub interval_ms: u64,
    /// qemu sampler: guest instructions between samples
    pub period: u64,
    pub timeout: f64,
    pub env: Vec<String>,
    pub event: Option<String>,
    /// Sample this running process instead of starting one.
    pub pid: Option<i32>,
    pub serve: crate::run::ServeOpts,
    pub command: Vec<String>,
}

fn parse_env(env: &[String]) -> Result<Vec<(String, String)>> {
    env.iter()
        .map(|e| e.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).ok_or_else(|| anyhow!("--env expects NAME=value, got `{e}`")))
        .collect()
}

pub fn record(project: &Project, out: &Out, args: &RecordArgs) -> Result<()> {
    if let Some(pid) = args.pid {
        return record_attached(project, out, args, pid);
    }
    if args.command.is_empty() {
        bail!("nothing to profile; usage: abyss prof record [-V variant] -- <program> [args]");
    }
    let serve = args.serve.to_serve(args.timeout)?;
    let db = project.open_db()?;
    let resolved = resolve_program(project, &db, args.revision.as_deref(), args.variant.as_deref(), &args.command[0])?;
    let emulated = crate::run::is_foreign(&resolved.scope);
    let sampler = match (args.sampler.as_str(), emulated) {
        ("auto", true) => "qemu",
        ("auto", false) => "perf",
        ("perf", true) => bail!(
            "perf on this host would profile the emulator, not the {} program; use --sampler qemu here, or record on \
             the target and `abyss prof import` the result",
            resolved.scope.target
        ),
        ("gdb", true) => bail!(
            "the emulator's gdbstub cannot interrupt a running program, so GDB sampling does not work for {}; \
             use --sampler qemu",
            resolved.scope.target
        ),
        ("qemu", false) => bail!("--sampler qemu is for emulated targets; use perf (or gdb) for native programs"),
        ("perf", false) => "perf",
        ("gdb", false) => "gdb",
        ("qemu", true) => "qemu",
        (other, _) => bail!("unknown sampler `{other}` (auto, perf, gdb, qemu)"),
    };
    let cwd = std::env::current_dir()?;
    let scratch = scratch_dir(project, "prof");
    let env = parse_env(&args.env)?;
    let mut argv = vec![resolved.program.to_string_lossy().to_string()];
    argv.extend(args.command[1..].iter().cloned());
    let started = now();
    // Samples name the file the kernel mapped, which is the link's target.
    let exe_path = resolved.real_path.to_string_lossy().to_string();

    let (run_id, stats, how, outcome) = if sampler == "perf" {
        let perf = crate::toolchain::which("perf").ok_or_else(|| anyhow!("perf is not installed; use --sampler gdb"))?;
        let recorded = abyss_prof::record(&abyss_prof::RecordOptions {
            perf: perf.to_string_lossy().to_string(),
            freq: args.freq,
            event: args.event.clone(),
            program: resolved.program.clone(),
            args: args.command[1..].to_vec(),
            cwd: cwd.clone(),
            env,
            scratch: scratch.clone(),
            serve,
        })?;
        let text = abyss_prof::script(&perf.to_string_lossy(), &recorded.data)?;
        let parsed = abyss_prof::parse_script(&text);
        let located = abyss_prof::locate(&parsed);
        let outcome = outcome_of(recorded.exit_code, recorded.signal.clone(), recorded.served.clone(), recorded.duration_ms, &recorded.stdout_tail, &recorded.stderr_tail);
        let note = Some(format!(
            "{}perf {} at {} Hz; data in {}",
            served_note(outcome.served.as_ref()),
            recorded.event,
            args.freq,
            project.short(&scratch.to_string_lossy())
        ));
        let run_id = store_run(&db, &resolved.scope, resolved.binary_id, "perf", &argv, &cwd, started, &outcome, note)?;
        let stats = abyss_prof::store(&db, run_id, (&exe_path, resolved.binary_id), &located)?;
        (run_id, stats, format!("perf, {} at {} Hz", recorded.event, args.freq), outcome)
    } else if sampler == "qemu" {
        if resolved.scope.target != "riscv64" {
            bail!("only riscv64 programs can be profiled in the emulator; `{}` is built for {}", resolved.scope.variant, resolved.scope.target);
        }
        let config = project.config();
        let qemu = config.qemu_riscv64.ok_or_else(|| anyhow!("no emulator configured; run `abyss init --qemu-riscv64 <path>`"))?;
        let recorded = abyss_prof::qemu::record(&abyss_prof::qemu::QemuOptions {
            qemu,
            sysroot: config.riscv_sysroot,
            period: args.period,
            program: resolved.program.clone(),
            args: args.command[1..].to_vec(),
            cwd: cwd.clone(),
            env,
            scratch: scratch.clone(),
            serve,
        })?;
        let text = std::fs::read_to_string(&recorded.samples_path)
            .map_err(|e| anyhow!("the emulator wrote no samples ({e}); stderr: {}", recorded.stderr_tail.trim()))?;
        let profile = abyss_prof::qemu::parse(&text);
        let located = abyss_prof::qemu::locate(&profile);
        let outcome = outcome_of(recorded.exit_code, recorded.signal.clone(), recorded.served.clone(), recorded.duration_ms, &recorded.stdout_tail, &recorded.stderr_tail);
        let note = Some(format!(
            "{}qemu plugin, one sample per {} guest instructions: an instruction-count profile, not hardware time",
            served_note(outcome.served.as_ref()),
            args.period
        ));
        let run_id = store_run(&db, &resolved.scope, resolved.binary_id, "perf", &argv, &cwd, started, &outcome, note)?;
        let stats = abyss_prof::store(&db, run_id, (&exe_path, resolved.binary_id), &located)?;
        (run_id, stats, format!("qemu plugin, every {} instructions", args.period), outcome)
    } else {
        let request = RunRequest {
            gdb: project.config().gdb.unwrap_or_else(|| "gdb".into()),
            program: resolved.program.clone(),
            args: args.command[1..].to_vec(),
            cwd: cwd.clone(),
            env,
            probes: Vec::new(),
            max_hits: 0,
            timeout: Duration::from_secs_f64(args.timeout.max(0.5)),
            launcher: launcher_for(project, &resolved.scope)?,
            scratch: scratch.clone(),
            symbolizer: symbolizer(project),
            stdin: None,
            serve,
            leaks: false,
        };
        let sampled = abyss_gdb::sample_run(&request, Duration::from_millis(args.interval_ms.max(5)))?;
        let located = locate_gdb_samples(&db, resolved.binary_id, &exe_path, &sampled);
        let note = Some(format!(
            "{}sampled through gdb every {} ms{}; low rate, and time under an emulator is not hardware time",
            served_note(sampled.outcome.served.as_ref()),
            args.interval_ms,
            if emulated { " (emulated target)" } else { "" }
        ));
        let run_id = store_run(&db, &resolved.scope, resolved.binary_id, "gdb-sample", &argv, &cwd, started, &sampled.outcome, note)?;
        let stats = abyss_prof::store(&db, run_id, (&exe_path, resolved.binary_id), &located)?;
        (run_id, stats, format!("gdb sampler, every {} ms", args.interval_ms), sampled.outcome)
    };
    summarize(&db, out, run_id, &resolved.scope.variant, &stats, &how, &outcome)
}

/// The outcome of a profiled run that was not under GDB.
fn outcome_of(exit_code: Option<i32>, signal: Option<String>, served: Option<abyss_gdb::Served>, duration_ms: u64, stdout_tail: &str, stderr_tail: &str) -> RunOutcome {
    let mut outcome = RunOutcome {
        status: if signal.is_some() { "signaled".into() } else { "exited".into() },
        exit_code,
        signal,
        duration_ms,
        stdout_tail: stdout_tail.to_string(),
        stderr_tail: stderr_tail.to_string(),
        ..Default::default()
    };
    if let Some(served) = served {
        abyss_gdb::run::apply_served(&mut outcome, served);
    }
    outcome
}

/// `abyss prof record --pid`: sample a process that is already running, and leave it
/// running.
fn record_attached(project: &Project, out: &Out, args: &RecordArgs, pid: i32) -> Result<()> {
    if !matches!(args.sampler.as_str(), "auto" | "perf") {
        bail!("a running process can only be sampled with perf (--sampler {} starts the program itself)", args.sampler);
    }
    if let Some(flag) = args.serve.adjustment() {
        bail!("{flag} does not apply with --pid: the process is already running, and abyss does not stop it");
    }
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map_err(|e| anyhow!("cannot look at process {pid}: {e} (is it running, and does it belong to you?)"))?;
    let exe_text = exe.to_string_lossy().to_string();
    if exe_text.ends_with(" (deleted)") {
        bail!(
            "the program file of process {pid} ({}) was replaced or removed after the process started, so its \
             addresses can no longer be matched to a binary; restart the process and try again",
            exe_text.trim_end_matches(" (deleted)")
        );
    }
    if exe.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("qemu-")) {
        bail!("process {pid} is an emulator ({exe_text}); perf would profile the emulator, not the program inside it");
    }
    let db = project.open_db()?;
    let resolved = resolve_program(project, &db, args.revision.as_deref(), args.variant.as_deref(), &exe_text)?;
    let perf = crate::toolchain::which("perf").ok_or_else(|| anyhow!("perf is not installed; sampling a running process needs it"))?;
    // Ten seconds unless told otherwise; with --while alone, as long as the command takes.
    let mut serve = match args.serve.to_serve(args.timeout)? {
        Some(serve) => serve,
        None => abyss_gdb::Serve::new(Some(Duration::from_secs(10)), None),
    };
    // perf is attached within a fraction of a second; the client starts after that.
    serve.ready_after = Duration::from_millis(300);
    let cwd = std::env::current_dir()?;
    let scratch = scratch_dir(project, "prof");
    let started = now();
    let recorded = abyss_prof::record_attached(&abyss_prof::AttachOptions {
        perf: perf.to_string_lossy().to_string(),
        freq: args.freq,
        event: args.event.clone(),
        pid,
        cwd: cwd.clone(),
        scratch: scratch.clone(),
        serve,
    })?;
    let text = abyss_prof::script(&perf.to_string_lossy(), &recorded.data)?;
    let parsed = abyss_prof::parse_script(&text);
    let located = abyss_prof::locate(&parsed);
    let served = recorded.served.clone().unwrap_or_default();
    let sampled_secs = served.served_ms().unwrap_or(recorded.duration_ms) as f64 / 1000.0;
    let outcome = RunOutcome {
        status: "attached".into(),
        duration_ms: recorded.duration_ms,
        notes: served.notes.clone(),
        served: Some(served),
        ..Default::default()
    };
    let argv: Vec<String> = std::fs::read(format!("/proc/{pid}/cmdline"))
        .ok()
        .map(|bytes| bytes.split(|b| *b == 0).filter(|a| !a.is_empty()).map(|a| String::from_utf8_lossy(a).into_owned()).collect())
        .filter(|argv: &Vec<String>| !argv.is_empty())
        .unwrap_or_else(|| vec![exe_text.clone()]);
    let clients: Vec<String> = outcome.served.as_ref().map(crate::run::served_lines).unwrap_or_default();
    let note = Some(format!(
        "attached to process {pid} for {sampled_secs:.1}s; {}perf {} at {} Hz; data in {}",
        clients.iter().map(|c| format!("{c}; ")).collect::<String>(),
        recorded.event,
        args.freq,
        project.short(&scratch.to_string_lossy())
    ));
    let exe_path = resolved.real_path.to_string_lossy().to_string();
    let run_id = store_run(&db, &resolved.scope, resolved.binary_id, "perf", &argv, &cwd, started, &outcome, note)?;
    let stats = abyss_prof::store(&db, run_id, (&exe_path, resolved.binary_id), &located)?;
    let how = format!("perf attached to process {pid} for {sampled_secs:.1}s, {} at {} Hz", recorded.event, args.freq);
    summarize(&db, out, run_id, &resolved.scope.variant, &stats, &how, &outcome)
}

/// Print what was recorded and the top of the profile.
fn summarize(db: &Db, out: &Out, run_id: i64, variant: &str, stats: &abyss_prof::StoreStats, how: &str, outcome: &RunOutcome) -> Result<()> {
    let served = outcome.served.as_ref();
    if out.json {
        println!(
            "{}",
            serde_json::json!({
                "run": run_id,
                "samples": stats.samples,
                "stacks": stats.stacks,
                "sampler": how,
                "status": outcome.status,
                "notes": outcome.notes,
                "served": crate::run::served_json(served),
            })
        );
        return Ok(());
    }
    println!("run {run_id} ({variant}): {} samples, {} distinct stacks ({how})", stats.samples, stats.stacks);
    match outcome.status.as_str() {
        "stopped" => println!("  {}", crate::run::stopped_text(outcome)),
        "timeout" if served.is_some_and(|s| s.ignored_stop) => println!("  did not stop when asked to"),
        _ => {}
    }
    for line in served.map(crate::run::served_lines).unwrap_or_default() {
        println!("  {line}");
    }
    for note in &outcome.notes {
        println!("  note: {note}");
    }
    if stats.samples == 0 {
        println!(
            "{}",
            if served.is_some() {
                "no samples: the program used no processor time while it was watched; give it work with --while <command>"
            } else {
                "no samples: the program finished before the first sample; give it more work or raise --freq"
            }
        );
        return Ok(());
    }
    if stats.samples < 100 {
        println!("note: fewer than 100 samples; percentages below are rough");
    }
    let table = views::prof_top(run_id).page(db, out.rows(12), 0)?;
    out.table(table, "");
    crate::run::print_client_output(served);
    println!("next: abyss prof lines <function> | abyss dis <function> | abyss prof callers <function>");
    Ok(())
}

/// Turn the run-time addresses GDB reported into addresses in the files they came from.
fn locate_gdb_samples(db: &Db, binary_id: i64, exe_path: &str, sampled: &abyss_gdb::SampledRun) -> Vec<(i64, Vec<FrameLoc>)> {
    let main_elf = db.scalar_i64("SELECT addr FROM function WHERE binary_id = ?1 AND name = 'main'", &[int(binary_id)]).ok().flatten();
    let exe_base = match (sampled.outcome.main_addr, main_elf) {
        (Some(runtime), Some(elf)) => runtime.wrapping_sub(elf as u64),
        _ => 0,
    };
    let mut lib_bases: Vec<(String, u64)> = Vec::new();
    for module in &sampled.outcome.modules {
        if let Ok(image) = abyss_elf::Image::load(Path::new(&module.path)) {
            lib_bases.push((module.path.clone(), image.bias_from_range_start(module.range_start)));
        }
    }
    sampled
        .samples
        .iter()
        .map(|(tid, frames)| {
            let located = frames
                .iter()
                .filter_map(|f| {
                    let addr = f.addr?;
                    Some(match &f.module {
                        Some(module) => match lib_bases.iter().find(|(p, _)| p == module) {
                            Some((path, base)) => FrameLoc { module: Some(path.clone()), addr: addr.wrapping_sub(*base) },
                            None => FrameLoc { module: Some(module.clone()), addr },
                        },
                        None => FrameLoc { module: Some(exe_path.to_string()), addr: addr.wrapping_sub(exe_base) },
                    })
                })
                .collect();
            (*tid, located)
        })
        .collect()
}

/// Import `perf script` text recorded elsewhere (for example on RISC-V hardware). The
/// text must come from `perf script --no-inline --show-mmap-events -F pid,tid,period,event,ip,dso`.
pub fn import(project: &Project, out: &Out, revision: Option<&str>, variant: Option<&str>, script: &Path, program: &str, map: &[String]) -> Result<()> {
    let db = project.open_db()?;
    let resolved = resolve_program(project, &db, revision, variant, program)?;
    let text = std::fs::read_to_string(script).map_err(|e| anyhow!("reading {}: {e}", script.display()))?;
    let mut parsed = abyss_prof::parse_script(&text);
    if parsed.samples.is_empty() {
        bail!(
            "no samples found in {}; it must be the output of `perf script {}`",
            script.display(),
            abyss_prof::SCRIPT_ARGS.join(" ")
        );
    }
    // Paths on the target differ from paths here: --map TARGET=LOCAL rewrites them, and
    // the program's own name is matched automatically.
    let exe_path = resolved.real_path.to_string_lossy().to_string();
    // The target machine may know the program under either name: the one it was started
    // by, or the file a link by that name points to.
    let name_of = |p: &Path| p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let exe_names = [name_of(&resolved.real_path), name_of(&resolved.program)];
    let maps: Vec<(String, String)> = map
        .iter()
        .map(|m| m.split_once('=').map(|(a, b)| (a.to_string(), b.to_string())).ok_or_else(|| anyhow!("--map expects TARGET_PATH=LOCAL_PATH, got `{m}`")))
        .collect::<Result<_>>()?;
    for mapping in &mut parsed.mappings {
        if let Some((_, local)) = maps.iter().find(|(target, _)| *target == mapping.path) {
            mapping.path = local.clone();
        } else if exe_names.contains(&name_of(Path::new(&mapping.path))) {
            mapping.path = exe_path.clone();
        }
    }
    let located = abyss_prof::locate(&parsed);
    let outcome = RunOutcome { status: "exited".into(), ..Default::default() };
    let argv = vec![resolved.program.to_string_lossy().to_string()];
    let note = Some(format!("imported from {}", script.display()));
    let run_id = store_run(&db, &resolved.scope, resolved.binary_id, "perf", &argv, &std::env::current_dir()?, now(), &outcome, note)?;
    let stats = abyss_prof::store(&db, run_id, (&exe_path, resolved.binary_id), &located)?;
    if !out.json {
        println!(
            "run {run_id} ({}): imported {} samples, {} distinct stacks; {} samples have a leaf outside indexed functions",
            resolved.scope.variant, stats.samples, stats.stacks, stats.unresolved_leaves
        );
    }
    let table = views::prof_top(run_id).page(&db, out.rows(12), 0)?;
    out.table(table, "");
    Ok(())
}

fn pick_run(db: &Db, project: &Project, revision: Option<&str>, variant: Option<&str>, run: Option<i64>) -> Result<(i64, views::Scope)> {
    let scope = views::resolve_scope(db, revision, variant)?;
    let _ = project;
    match run {
        Some(id) => {
            let has = db.scalar_i64("SELECT count(*) FROM sample WHERE run_id = ?1", &[int(id)])?.unwrap_or(0);
            if has == 0 {
                bail!("run {id} has no profile samples (see `abyss runs`)");
            }
            Ok((id, scope))
        }
        None => views::latest_profile_run(db, scope.variant_id)?
            .map(|id| (id, scope.clone()))
            .ok_or_else(|| anyhow!("no profile recorded for variant `{}`; run `abyss prof record -- <program>`", scope.variant)),
    }
}

fn header(db: &Db, out: &Out, run: i64) -> Result<()> {
    if out.json {
        return Ok(());
    }
    let t = db.query(
        "SELECT v.name, (SELECT sum(count) FROM sample WHERE run_id = x.id), x.note, x.argv
         FROM run x LEFT JOIN variant v ON v.id = x.variant_id WHERE x.id = ?1",
        &[int(run)],
    )?;
    if let Some(r) = t.rows.first() {
        println!("profile run {run} ({}): {} samples; {}", r[0].show(), r[1].show(), out.short(&r[2].show()));
    }
    Ok(())
}

pub fn top(project: &Project, out: &Out, revision: Option<&str>, variant: Option<&str>, run: Option<i64>, inlined: bool) -> Result<()> {
    let db = project.open_db_readonly()?;
    let (run, _) = pick_run(&db, project, revision, variant, run)?;
    header(&db, out, run)?;
    if inlined {
        out.query(&db, &views::prof_top_inlined(run), "no samples")?;
    } else {
        out.query(&db, &views::prof_top(run), "no samples")?;
    }
    Ok(())
}

pub fn neighbours(project: &Project, out: &Out, revision: Option<&str>, variant: Option<&str>, run: Option<i64>, function: &str, callers: bool) -> Result<()> {
    let db = project.open_db_readonly()?;
    let (run, _) = pick_run(&db, project, revision, variant, run)?;
    header(&db, out, run)?;
    out.query(
        &db,
        &views::prof_neighbours(run, function, callers),
        "no such frames in this profile (use the function name as `abyss prof top` prints it)",
    )?;
    Ok(())
}

pub fn lines(project: &Project, out: &Out, revision: Option<&str>, variant: Option<&str>, binary: Option<&str>, run: Option<i64>, function: &str) -> Result<()> {
    let db = project.open_db_readonly()?;
    let (run, scope) = pick_run(&db, project, revision, variant, run)?;
    let bin = views::resolve_binary(&db, &scope, binary)?;
    let f = views::find_function(&db, bin.id, function)?;
    header(&db, out, run)?;
    let mut table = views::prof_lines(run, f.id).page(&db, out.rows(30), out.offset)?;
    // Add the source text so the hot lines can be read without opening the file.
    table.cols.push("source".into());
    for row in &mut table.rows {
        let text = match (row[3].as_str(), row[0].as_i64()) {
            (Some(file), Some(line)) => out
                .places()
                .source(file)
                .and_then(|path| std::fs::read(path).ok())
                .and_then(|bytes| String::from_utf8_lossy(&bytes).lines().nth((line - 1).max(0) as usize).map(|l| l.trim().to_string()))
                .unwrap_or_default(),
            _ => String::new(),
        };
        row.push(abyss_db::Cell::Text(text));
    }
    if !out.json {
        println!("self samples of {} by source line (lines of inlined callees included)", f.display);
    }
    out.table(table, "this function has no self samples in the profile");
    Ok(())
}

pub fn diff(project: &Project, out: &Out, a: i64, b: i64) -> Result<()> {
    let db = project.open_db_readonly()?;
    for id in [a, b] {
        header(&db, out, id)?;
    }
    if !out.json {
        println!("self time per function, run {b} minus run {a} (percentage points)");
    }
    out.query(&db, &views::prof_diff(a, b), "no samples in either run")?;
    Ok(())
}
