//! abyss-prof: sampling profiles. Records with `perf`, reads `perf script` text (also
//! text captured on another machine), and stores deduplicated call stacks whose frames
//! are addresses in indexed binaries.

pub mod qemu;

use abyss_db::rusqlite::params;
use abyss_db::{int, Db};
use abyss_gdb::{Serve, Served};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One executable mapping of a process, from a `PERF_RECORD_MMAP2` event.
#[derive(Debug, Clone, PartialEq)]
pub struct Mapping {
    pub pid: i64,
    pub start: u64,
    pub len: u64,
    pub pgoff: u64,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawSample {
    pub pid: i64,
    pub tid: i64,
    /// Run-time instruction addresses, leaf first.
    pub frames: Vec<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub mappings: Vec<Mapping>,
    pub samples: Vec<RawSample>,
}

/// The `perf script` invocation whose output [`parse_script`] reads. Run the same on a
/// target machine to import its profile.
pub const SCRIPT_ARGS: [&str; 5] = ["--no-inline", "--show-mmap-events", "-F", "pid,tid,period,event,ip,dso", "--ns"];

fn parse_hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()
}

fn parse_mmap(line: &str) -> Option<Mapping> {
    // "... PERF_RECORD_MMAP2 PID/TID: [0xSTART(0xLEN) @ 0xPGOFF ...]: r-xp PATH"
    let rest = line.split("PERF_RECORD_MMAP").nth(1)?;
    let after_kind = rest.split_once(' ')?.1;
    let pid: i64 = after_kind.split('/').next()?.trim().parse().ok()?;
    let open = rest.find('[')?;
    let close = rest[open..].find("]:")? + open;
    let inside = &rest[open + 1..close];
    let (range, tail) = inside.split_once(" @ ")?;
    let (start, len) = range.split_once('(')?;
    let pgoff = tail.split_whitespace().next()?;
    let mut after = rest[close + 2..].trim().splitn(2, ' ');
    let perms = after.next()?;
    let path = after.next()?.trim();
    if !perms.contains('x') {
        return None;
    }
    Some(Mapping {
        pid,
        start: parse_hex(start)?,
        len: parse_hex(len.trim_end_matches(')'))?,
        pgoff: parse_hex(pgoff)?,
        path: path.to_string(),
    })
}

/// Parse the text printed by `perf script` with [`SCRIPT_ARGS`].
pub fn parse_script(text: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut current: Option<RawSample> = None;
    for line in text.lines() {
        if line.contains("PERF_RECORD_") {
            if let Some(m) = parse_mmap(line) {
                out.mappings.push(m);
            }
            continue;
        }
        if line.trim().is_empty() {
            if let Some(s) = current.take() {
                if !s.frames.is_empty() {
                    out.samples.push(s);
                }
            }
            continue;
        }
        if line.starts_with(char::is_whitespace) && current.is_some() {
            // "\t    7f4cfc976a87 (/usr/lib/libc.so.6)"
            if let Some(ip) = line.split_whitespace().next().and_then(parse_hex) {
                let sample = current.as_mut().unwrap();
                if sample.frames.len() < 96 {
                    sample.frames.push(ip);
                }
            }
            continue;
        }
        // Sample header: "PID/TID  PERIOD EVENT:" (possibly preceded by a command name)
        if let Some(s) = current.take() {
            if !s.frames.is_empty() {
                out.samples.push(s);
            }
        }
        let ids = line.split_whitespace().find(|tok| {
            let mut parts = tok.split('/');
            matches!((parts.next(), parts.next(), parts.next()), (Some(a), Some(b), None)
                if !a.is_empty() && !b.is_empty() && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit()))
        });
        if let Some(tok) = ids {
            let (pid, tid) = tok.split_once('/').unwrap();
            current = Some(RawSample { pid: pid.parse().unwrap_or(0), tid: tid.parse().unwrap_or(0), frames: Vec::new() });
        }
    }
    if let Some(s) = current {
        if !s.frames.is_empty() {
            out.samples.push(s);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct RecordOptions {
    pub perf: String,
    pub freq: u32,
    /// perf event; `None` tries hardware cycles first and falls back to cpu-clock.
    pub event: Option<String>,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
    /// Directory for perf.data and the program's captured output.
    pub scratch: PathBuf,
    /// The program does not end by itself: serve, then ask it to stop.
    pub serve: Option<Serve>,
}

#[derive(Debug, Clone, Default)]
pub struct Recorded {
    pub exit_code: Option<i32>,
    /// The signal that ended the program, when one did.
    pub signal: Option<String>,
    /// How serving went, for a long-running program.
    pub served: Option<Served>,
    pub duration_ms: u64,
    pub event: String,
    pub data: PathBuf,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

pub(crate) fn tail(path: &Path, max: usize) -> String {
    let Ok(bytes) = std::fs::read(path) else { return String::new() };
    let start = bytes.len().saturating_sub(max);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// The sampling events to try, in order of preference.
fn candidate_events(event: &Option<String>) -> Vec<String> {
    match event {
        Some(e) => vec![e.clone()],
        None => vec!["cycles:u".into(), "cpu-clock:u".into()],
    }
}

fn no_event(last_error: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "perf could not open a sampling event ({last_error}). User-space sampling needs \
         kernel.perf_event_paranoid <= 2."
    )
}

/// The first of the candidate events this machine can sample with, found by profiling a
/// program that does nothing. A long-running program is started once, so the event has
/// to be known before it starts.
fn pick_event(perf: &str, freq: u32, event: &Option<String>, scratch: &Path) -> Result<String> {
    let probe = scratch.join("probe.data");
    let mut last_error = String::new();
    for candidate in candidate_events(event) {
        let out = Command::new(perf)
            .args(["record", "-q", "-e", &candidate, "-F", &freq.to_string(), "-g", "--user-callchains", "-o"])
            .arg(&probe)
            .args(["--", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .with_context(|| format!("starting `{perf}`"))?;
        let stderr_text = String::from_utf8_lossy(&out.stderr).into_owned();
        let usable = out.status.success() && !stderr_text.contains("Failure to open");
        let _ = std::fs::remove_file(&probe);
        if usable {
            return Ok(candidate);
        }
        last_error = stderr_text.lines().take(3).collect::<Vec<_>>().join(" ");
    }
    Err(no_event(&last_error))
}

/// Exit code and ending signal of a finished process.
pub(crate) fn ending(status: Option<std::process::ExitStatus>) -> (Option<i32>, Option<String>) {
    use std::os::unix::process::ExitStatusExt;
    match status {
        Some(status) => (status.code(), status.signal().map(abyss_gdb::serve::signal_name)),
        None => (None, None),
    }
}

/// Run the program under `perf record`, user space only, with frame-pointer call chains.
pub fn record(opts: &RecordOptions) -> Result<Recorded> {
    std::fs::create_dir_all(&opts.scratch)?;
    let data = opts.scratch.join("perf.data");
    let stdout_path = opts.scratch.join("stdout");
    let perf_err = opts.scratch.join("perf.stderr");
    // perf's own diagnostics and the program's stderr share a stream; the program's
    // stdout is kept apart.
    let command = |event: &str| -> Result<Command> {
        let mut cmd = Command::new(&opts.perf);
        cmd.args(["record", "-q", "-e", event, "-F", &opts.freq.to_string(), "-g", "--user-callchains", "-o"])
            .arg(&data)
            .arg("--")
            .arg(&opts.program)
            .args(&opts.args)
            .current_dir(&opts.cwd)
            .envs(opts.env.iter().cloned())
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&stdout_path)?)
            .stderr(std::fs::File::create(&perf_err)?);
        Ok(cmd)
    };

    if let Some(serve) = &opts.serve {
        let event = pick_event(&opts.perf, opts.freq, &opts.event, &opts.scratch)?;
        let started = std::time::Instant::now();
        let mut child = command(&event)?.spawn().with_context(|| format!("starting `{}`", opts.perf))?;
        // perf is the wrapper; the program is the process perf started.
        let program = |perf: &std::process::Child| abyss_gdb::serve::children_of(perf.id() as i32).first().copied();
        let (status, served) = abyss_gdb::serve::supervise(&mut child, serve, &opts.cwd, &opts.scratch, &program, None);
        let (exit_code, signal) = ending(status);
        return Ok(Recorded {
            exit_code,
            signal,
            served: Some(served),
            duration_ms: started.elapsed().as_millis() as u64,
            event,
            data,
            stdout_tail: tail(&stdout_path, 4000),
            stderr_tail: tail(&perf_err, 4000),
        });
    }

    let mut last_error = String::new();
    for event in candidate_events(&opts.event) {
        let started = std::time::Instant::now();
        let status = command(&event)?.status().with_context(|| format!("starting `{}`", opts.perf))?;
        let stderr_text = std::fs::read_to_string(&perf_err).unwrap_or_default();
        if stderr_text.contains("Failure to open") || (!data.is_file() && !status.success()) {
            last_error = stderr_text.lines().take(3).collect::<Vec<_>>().join(" ");
            continue;
        }
        let (exit_code, signal) = ending(Some(status));
        return Ok(Recorded {
            exit_code,
            signal,
            served: None,
            duration_ms: started.elapsed().as_millis() as u64,
            event,
            data,
            stdout_tail: tail(&stdout_path, 4000),
            stderr_tail: tail(&perf_err, 4000),
        });
    }
    Err(no_event(&last_error))
}

/// Sampling a process that is already running.
#[derive(Debug, Clone)]
pub struct AttachOptions {
    pub perf: String,
    pub freq: u32,
    pub event: Option<String>,
    pub pid: i32,
    /// Where the client command runs.
    pub cwd: PathBuf,
    pub scratch: PathBuf,
    /// For how long, and the client command to run meanwhile. The stop signal in here is
    /// not used: the process is not abyss's to stop.
    pub serve: Serve,
}

/// Attach `perf record` to a running process for a while. The process itself is left
/// alone: when the time is up or the client command is done, it is perf that is stopped.
pub fn record_attached(opts: &AttachOptions) -> Result<Recorded> {
    std::fs::create_dir_all(&opts.scratch)?;
    let data = opts.scratch.join("perf.data");
    let perf_err = opts.scratch.join("perf.stderr");
    let event = pick_event(&opts.perf, opts.freq, &opts.event, &opts.scratch)?;
    let started = std::time::Instant::now();
    let mut child = Command::new(&opts.perf)
        .args(["record", "-q", "-e", &event, "-F", &opts.freq.to_string(), "-g", "--user-callchains", "-p", &opts.pid.to_string(), "-o"])
        .arg(&data)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&perf_err)?)
        .spawn()
        .with_context(|| format!("starting `{}`", opts.perf))?;
    // perf ends cleanly on SIGINT, writing what it has.
    let mut serve = opts.serve.clone();
    serve.stop_signal = libc_sigint();
    serve.stop_signal_name = "SIGINT".into();
    let perf_itself = |perf: &std::process::Child| Some(perf.id() as i32);
    let (_, mut served) = abyss_gdb::serve::supervise(&mut child, &serve, &opts.cwd, &opts.scratch, &perf_itself, Some(opts.pid));
    let stderr_text = std::fs::read_to_string(&perf_err).unwrap_or_default();
    if !data.is_file() || std::fs::metadata(&data).map(|m| m.len() == 0).unwrap_or(true) {
        bail!(
            "perf could not sample process {}: {}",
            opts.pid,
            stderr_text.lines().take(3).collect::<Vec<_>>().join(" ").trim()
        );
    }
    if served.stop_ms.is_none() {
        served.notes.push(format!("process {} ended while it was being sampled", opts.pid));
    }
    Ok(Recorded {
        exit_code: None,
        signal: None,
        served: Some(served),
        duration_ms: started.elapsed().as_millis() as u64,
        event,
        data,
        stdout_tail: String::new(),
        stderr_tail: tail(&perf_err, 4000),
    })
}

/// SIGINT without a dependency on libc in this crate.
fn libc_sigint() -> i32 {
    abyss_gdb::serve::signal_by_name("INT").map(|(number, _)| number).unwrap_or(2)
}

/// `perf script` text for a perf.data file.
pub fn script(perf: &str, data: &Path) -> Result<String> {
    let out = Command::new(perf)
        .arg("script")
        .arg("-i")
        .arg(data)
        .args(SCRIPT_ARGS)
        .stderr(Stdio::null())
        .output()
        .with_context(|| format!("running `{perf} script`"))?;
    if !out.status.success() && out.stdout.is_empty() {
        bail!("`perf script` failed on {}", data.display());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// A frame located in a file: the module's path and the address as the file defines it.
#[derive(Debug, Clone, PartialEq)]
pub struct FrameLoc {
    pub module: Option<String>,
    pub addr: u64,
}

/// Turn run-time addresses into (module, address-in-file) using the recorded mappings.
pub fn locate(parsed: &Parsed) -> Vec<(i64, Vec<FrameLoc>)> {
    let mut images: HashMap<String, Option<abyss_elf::Image>> = HashMap::new();
    let mut out = Vec::with_capacity(parsed.samples.len());
    for sample in &parsed.samples {
        let mut frames = Vec::with_capacity(sample.frames.len());
        for &ip in &sample.frames {
            // Later mappings win: an address range can be reused after an unmap.
            let mapping = parsed.mappings.iter().rev().find(|m| m.pid == sample.pid && ip >= m.start && ip < m.start + m.len);
            let Some(m) = mapping else {
                frames.push(FrameLoc { module: None, addr: ip });
                continue;
            };
            let image = images.entry(m.path.clone()).or_insert_with(|| {
                let p = Path::new(&m.path);
                if p.is_file() {
                    abyss_elf::Image::load(p).ok()
                } else {
                    None
                }
            });
            let offset = ip - m.start + m.pgoff;
            match image.as_ref().and_then(|img| img.offset_to_vaddr(offset)) {
                Some(addr) => frames.push(FrameLoc { module: Some(m.path.clone()), addr }),
                None => frames.push(FrameLoc { module: Some(m.path.clone()), addr: offset }),
            }
        }
        out.push((sample.tid, frames));
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct StoreStats {
    pub samples: usize,
    pub stacks: usize,
    pub unresolved_leaves: usize,
}

struct FunctionTable {
    /// (addr, size, id, display), sorted by addr.
    rows: Vec<(u64, u64, i64, String)>,
}

impl FunctionTable {
    fn load(db: &Db, binary_id: i64) -> Result<FunctionTable> {
        let t = db.query("SELECT addr, size, id, display FROM function WHERE binary_id = ?1 ORDER BY addr", &[int(binary_id)])?;
        Ok(FunctionTable {
            rows: t
                .rows
                .iter()
                .map(|r| (r[0].as_i64().unwrap_or(0) as u64, r[1].as_i64().unwrap_or(0) as u64, r[2].as_i64().unwrap_or(0), r[3].show()))
                .collect(),
        })
    }

    fn find(&self, addr: u64) -> Option<(i64, &str)> {
        let i = self.rows.partition_point(|r| r.0 <= addr).checked_sub(1)?;
        let (start, size, id, name) = &self.rows[i];
        (addr < start + (*size).max(1)).then_some((*id, name.as_str()))
    }
}

/// Store located samples for a run. `exe` is the run's own binary: (path, binary id).
/// Other modules are indexed as system libraries on first sight.
pub fn store(db: &Db, run_id: i64, exe: (&str, i64), samples: &[(i64, Vec<FrameLoc>)]) -> Result<StoreStats> {
    let mut stats = StoreStats::default();
    let exe_canonical = Path::new(exe.0).canonicalize().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| exe.0.to_string());
    let mut binaries: HashMap<String, Option<i64>> = HashMap::new();
    let mut tables: HashMap<i64, FunctionTable> = HashMap::new();

    // Index libraries before opening the transaction below.
    for (_, frames) in samples {
        for frame in frames {
            let Some(module) = &frame.module else { continue };
            if binaries.contains_key(module) {
                continue;
            }
            let canonical = Path::new(module).canonicalize().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| module.clone());
            let id = if canonical == exe_canonical {
                Some(exe.1)
            } else if Path::new(module).is_file() {
                abyss_index::index_binary(db, None, Path::new(module)).ok().map(|s| s.binary_id)
            } else {
                None
            };
            binaries.insert(module.clone(), id);
        }
    }
    for id in binaries.values().flatten() {
        if !tables.contains_key(id) {
            tables.insert(*id, FunctionTable::load(db, *id)?);
        }
    }

    let mut seen_stacks: std::collections::HashSet<i64> = std::collections::HashSet::new();
    let tx = db.conn.unchecked_transaction()?;
    {
        let mut find_stack = tx.prepare("SELECT id FROM stack WHERE hash = ?1")?;
        let mut insert_stack = tx.prepare("INSERT INTO stack(hash, depth) VALUES (?1, ?2)")?;
        let mut insert_frame =
            tx.prepare("INSERT INTO stack_frame(stack_id, idx, binary_id, addr, function_id, name) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?;
        let mut bump = tx.prepare(
            "INSERT INTO sample(run_id, stack_id, tid, count) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(run_id, stack_id, tid) DO UPDATE SET count = count + 1",
        )?;
        for (tid, frames) in samples {
            if frames.is_empty() {
                continue;
            }
            let mut hash: u64 = 0xcbf29ce484222325;
            let mut mix = |v: u64| {
                for b in v.to_le_bytes() {
                    hash ^= b as u64;
                    hash = hash.wrapping_mul(0x100000001b3);
                }
            };
            let resolved: Vec<(Option<i64>, u64)> = frames
                .iter()
                .map(|f| (f.module.as_ref().and_then(|m| binaries.get(m).copied().flatten()), f.addr))
                .collect();
            for (binary, addr) in &resolved {
                mix(binary.unwrap_or(-1) as u64);
                mix(*addr);
            }
            let key = format!("{hash:016x}-{}", resolved.len());
            let existing: Option<i64> = find_stack.query_row(params![key], |r| r.get(0)).ok();
            let stack_id = match existing {
                Some(id) => id,
                None => {
                    insert_stack.execute(params![key, resolved.len() as i64])?;
                    let id = tx.last_insert_rowid();
                    for (idx, ((binary, addr), frame)) in resolved.iter().zip(frames.iter()).enumerate() {
                        let found = binary.and_then(|b| tables.get(&b)).and_then(|t| t.find(*addr));
                        let name = match (found, &frame.module) {
                            (Some((_, name)), _) => name.to_string(),
                            (None, Some(module)) => {
                                format!("[{}]", Path::new(module).file_name().and_then(|n| n.to_str()).unwrap_or(module))
                            }
                            (None, None) => "[unknown]".to_string(),
                        };
                        insert_frame.execute(params![id, idx as i64, binary, *addr as i64, found.map(|(fid, _)| fid), name])?;
                    }
                    id
                }
            };
            // Stacks are shared between runs: count the ones this run has, not the ones
            // it was the first to see.
            seen_stacks.insert(stack_id);
            let leaf_known = resolved.first().and_then(|(b, a)| b.and_then(|b| tables.get(&b)).and_then(|t| t.find(*a))).is_some();
            if !leaf_known {
                stats.unresolved_leaves += 1;
            }
            bump.execute(params![run_id, stack_id, tid])?;
            stats.samples += 1;
        }
    }
    stats.stacks = seen_stacks.len();
    tx.commit()?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCRIPT: &str = " 2901776/2901776 PERF_RECORD_MMAP2 2901776/2901776: [0x55ad1f87c000(0x1000) @ 0x1000 <65b44f100e95d6b57b27e8f9b7c38c92c25a8c07>]: r-xp /home/u/demo/build/demo
 2901776/2901776 PERF_RECORD_MMAP2 2901776/2901776: [0x7f4cfcc3b000(0x2000) @ 0 00:00 0 0]: r-xp [vdso]
 2901776/2901776 PERF_RECORD_MMAP2 2901776/2901776: [0x7f4cfc824000(0x17b000) @ 0x24000 <6961407ef2e7877eabf5ed8c5a39aea9de7194c1>]: r-xp /usr/lib/libc.so.6
 2901776/2901776 PERF_RECORD_MMAP2 2901776/2901776: [0x7f4cfc800000(0x24000) @ 0 <6961>]: r--p /usr/lib/libc.so.6
2901776/2901776     250125 cpu_atom/cycles/u:
\t    7f4cfc976a87 (/usr/lib/libc.so.6)
\t    7f4cfc8a92a0 (/usr/lib/libc.so.6)
\t    55ad1f87c97b (/home/u/demo/build/demo)

2901776/2901779     250125 cpu_core/cycles/u:
\t    55ad1f87c49d (/home/u/demo/build/demo)
";

    #[test]
    fn parses_mappings_and_samples() {
        let p = parse_script(SCRIPT);
        assert_eq!(p.mappings.len(), 3, "the read-only mapping is not code");
        assert_eq!(p.mappings[0], Mapping { pid: 2901776, start: 0x55ad1f87c000, len: 0x1000, pgoff: 0x1000, path: "/home/u/demo/build/demo".into() });
        assert_eq!(p.mappings[1].path, "[vdso]");
        assert_eq!(p.samples.len(), 2);
        assert_eq!(p.samples[0].frames, [0x7f4cfc976a87, 0x7f4cfc8a92a0, 0x55ad1f87c97b]);
        assert_eq!((p.samples[1].pid, p.samples[1].tid), (2901776, 2901779));
    }

    #[test]
    fn locates_frames_without_the_files() {
        let p = parse_script(SCRIPT);
        let located = locate(&p);
        // The files do not exist here, so the address falls back to the file offset.
        assert_eq!(located[1].1[0], FrameLoc { module: Some("/home/u/demo/build/demo".into()), addr: 0x149d });
        assert_eq!(located[0].1[0].module.as_deref(), Some("/usr/lib/libc.so.6"));
    }
}
