//! Run a program to completion under GDB and record what happened: exit status, crashes
//! with stack and locals, sanitizer reports, and the values seen at probe points.
//!
//! The unit of interaction is the whole run, not a single step: the caller says up front
//! where to look (`probes`) and gets a table back. That is one tool call for an agent
//! instead of one per breakpoint hit.

use crate::mi::{Frame, Gdb, Stop};
use crate::sanitizer;
use crate::syscall;
use crate::serve::{Driver, Serve, Served, Step};
use abyss_db::{NewFinding, NewFrame};
use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub enum Launcher {
    /// GDB starts the program itself.
    Native,
    /// The program runs in a user-mode emulator whose gdbstub GDB connects to.
    Qemu { qemu: String, sysroot: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProbeSpec {
    /// Where to look: `file.c:42` or a function name.
    pub location: String,
    /// Expressions evaluated at each hit, in the language of the program.
    pub exprs: Vec<String>,
    /// Only record hits for which this expression is true.
    pub condition: Option<String>,
    /// For a probe of system calls, which ones: names and groups as GDB's
    /// `catch syscall` takes them, or none at all for every call. Then `location` only
    /// names the probe and `exprs` its two columns.
    pub syscalls: Option<Vec<String>>,
}

impl ProbeSpec {
    /// A probe that records system calls: `openat,connect`, `group:file`, or `all`.
    /// Whether a name exists is GDB's to say, when the probe is placed.
    pub fn syscalls(names: &str) -> Result<ProbeSpec> {
        let wanted: Vec<String> = names.split([',', ' ']).map(str::trim).filter(|n| !n.is_empty()).map(str::to_string).collect();
        if wanted.is_empty() {
            bail!("no system call named (expected names such as `openat,connect`, `group:file`, or `all`)");
        }
        let every = wanted.iter().any(|n| n == "all");
        Ok(ProbeSpec {
            location: format!("syscall {}", if every { "all".to_string() } else { wanted.join(",") }),
            exprs: vec!["call".into(), "result".into()],
            condition: None,
            syscalls: Some(if every { Vec::new() } else { wanted }),
        })
    }

    /// `LOCATION: expr, expr [if CONDITION]`, e.g. `vec.c:35: i, sum if i > 100`.
    pub fn parse(text: &str) -> Result<ProbeSpec> {
        // The location may itself contain one colon (file:line); expressions follow ": ".
        let (location, rest) = match text.split_once(": ") {
            Some((loc, rest)) => (loc.trim(), rest),
            None => (text.trim(), ""),
        };
        if location.is_empty() {
            bail!("empty probe location in `{text}` (expected `file.c:42: expr, expr`)");
        }
        let (exprs_text, condition) = match rest.rsplit_once(" if ") {
            Some((e, c)) => (e, Some(c.trim().to_string())),
            None => (rest, None),
        };
        Ok(ProbeSpec { location: location.to_string(), exprs: split_exprs(exprs_text), condition, syscalls: None })
    }
}

/// Split on commas that are not inside parentheses, brackets or quotes.
fn split_exprs(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut current = String::new();
    for c in text.chars() {
        match (quote, c) {
            (Some(q), _) => {
                if c == q {
                    quote = None;
                }
                current.push(c);
            }
            (None, '"') | (None, '\'') => {
                quote = Some(c);
                current.push(c);
            }
            (None, '(') | (None, '[') => {
                depth += 1;
                current.push(c);
            }
            (None, ')') | (None, ']') => {
                depth -= 1;
                current.push(c);
            }
            (None, ',') if depth <= 0 => {
                if !current.trim().is_empty() {
                    out.push(current.trim().to_string());
                }
                current.clear();
            }
            _ => current.push(c),
        }
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_string());
    }
    out
}

#[derive(Debug, Clone)]
pub struct RunRequest {
    pub gdb: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: Vec<(String, String)>,
    pub probes: Vec<ProbeSpec>,
    /// Stop recording a probe after this many hits (the run continues).
    pub max_hits: usize,
    pub timeout: Duration,
    pub launcher: Launcher,
    /// Directory for the program's captured output and sanitizer logs.
    pub scratch: PathBuf,
    /// llvm-symbolizer, so sanitizer reports carry function names and lines.
    pub symbolizer: Option<String>,
    pub stdin: Option<PathBuf>,
    /// The program does not end by itself: serve, then ask it to stop. `timeout` does not
    /// apply to such a run; the schedule in here bounds it.
    pub serve: Option<Serve>,
    /// Look for memory leaks when the program exits (an AddressSanitizer build run
    /// directly on this machine). See `LEAK_CHECK`.
    pub leaks: bool,
}

/// Where LeakSanitizer begins its check at exit. It stops the program's threads with
/// ptrace, which it cannot do while a debugger holds them: it would report a fatal error
/// instead of leaks. So GDB stops here and lets go of the program, which then finishes
/// on its own; by now the program's own exit handlers have run under GDB.
const LEAK_CHECK: &str = "__lsan::DoLeakCheck";

#[derive(Debug, Clone)]
pub struct Hit {
    pub thread: i64,
    pub values: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub spec: ProbeSpec,
    pub hits: Vec<Hit>,
    pub total_hits: usize,
    pub truncated: bool,
    /// Why the probe could not be placed, if it could not.
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Module {
    pub path: String,
    /// First run-time address GDB lists for the module. Depending on the GDB version this
    /// is the start of its mapping or of its `.text`; `Image::bias_from_range_start` in
    /// abyss-elf turns it into a load bias.
    pub range_start: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RunOutcome {
    /// exited | signaled | sanitizer | timeout | error | stopped (ended because abyss
    /// asked it to, after serving)
    pub status: String,
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub duration_ms: u64,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub findings: Vec<NewFinding>,
    pub probes: Vec<ProbeResult>,
    pub modules: Vec<Module>,
    /// Run-time address of `main`, to derive the executable's load base.
    pub main_addr: Option<u64>,
    pub notes: Vec<String>,
    /// How serving went, for a run of a long-running program.
    pub served: Option<Served>,
}

const FATAL_SIGNALS: [&str; 7] = ["SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE", "SIGABRT", "SIGSYS", "SIGTRAP"];

fn shell_quote(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "_-./=:@%+,".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub fn tail(path: &Path, max: usize) -> String {
    let Ok(bytes) = std::fs::read(path) else { return String::new() };
    let start = bytes.len().saturating_sub(max);
    let mut text = String::from_utf8_lossy(&bytes[start..]).into_owned();
    if start > 0 {
        // Drop the partial first line.
        if let Some(nl) = text.find('\n') {
            text = format!("…{}", &text[nl..]);
        }
    }
    text
}

fn free_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").context("finding a free TCP port")?;
    Ok(listener.local_addr()?.port())
}

/// Checks AddressSanitizer has but leaves off until its runtime is told:
/// - a global object of another source file used before it is initialised;
/// - comparing or subtracting two pointers that point into different objects. Only code
///   compiled with those checks asks (`abyss build --check pointer-compare`), so this
///   costs other programs nothing. At 1, a null pointer on either side is not reported.
///
/// What the caller sets in `ASAN_OPTIONS` comes after these and wins.
const ASAN_CHECKS: &str = "check_initialization_order=1:detect_invalid_pointer_pairs=1";

/// Environment the sanitizer runtimes need so their reports land in files we can read,
/// merged with whatever the caller already set for the same variables.
fn sanitizer_env(req: &RunRequest, log_dir: &Path, symbolizer: Option<&str>, leaks: bool) -> Vec<(String, String)> {
    let log = |name: &str| log_dir.join(name).to_string_lossy().to_string();
    // LeakSanitizer cannot run under ptrace: it is on only when GDB can let go of the
    // program in time (`leaks`). With exitcode=0 leaks do not replace the program's own
    // exit status, and its buffered output is still written.
    let leak_options = if leaks { "detect_leaks=1:exitcode=0" } else { "detect_leaks=0" };
    let mut wanted: Vec<(String, String)> = vec![
        ("ASAN_OPTIONS".into(), format!("abort_on_error=1:{ASAN_CHECKS}:{leak_options}:log_path={}", log("asan"))),
        ("UBSAN_OPTIONS".into(), format!("print_stacktrace=1:report_error_type=1:log_path={}", log("ubsan"))),
        ("TSAN_OPTIONS".into(), format!("log_path={}", log("tsan"))),
    ];
    if let Some(sym) = symbolizer {
        wanted.push(("ASAN_SYMBOLIZER_PATH".into(), sym.to_string()));
        wanted.push(("UBSAN_SYMBOLIZER_PATH".into(), sym.to_string()));
        wanted[2].1.push_str(&format!(":external_symbolizer_path={sym}"));
    }
    let mut out = Vec::new();
    for (name, value) in wanted {
        let user = req
            .env
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
            .or_else(|| std::env::var(&name).ok());
        out.push((name, match user {
            Some(u) if !u.is_empty() => format!("{value}:{u}"),
            _ => value,
        }));
    }
    for (name, value) in &req.env {
        if !out.iter().any(|(n, _)| n == name) {
            out.push((name.clone(), value.clone()));
        }
    }
    out
}

/// A symbolizer for programs running under an emulator with a sysroot.
///
/// The sanitizer runtime names each module by its path inside the emulated system
/// (`/lib/libc.so.6`), but the symbolizer is a host program: given that path it would open
/// the host's own C library and return names of unrelated functions. This wrapper points
/// such paths at the sysroot. It must be called `llvm-symbolizer`, because the runtime
/// picks its wire protocol from the program's name.
fn guest_symbolizer(scratch: &Path, real: &str, sysroot: &str) -> Result<String> {
    let dir = scratch.join("symbolizer");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("llvm-symbolizer");
    let sed_safe: String = sysroot.chars().flat_map(|c| if "\\&#".contains(c) { vec!['\\', c] } else { vec![c] }).collect();
    let script = format!(
        "#!/bin/sh\nsed -u -E 's#^((CODE|DATA|FRAME) \"?)(/usr)?/lib(64)?/#\\1{sed_safe}\\3/lib\\4/#' | {} \"$@\"\n",
        shell_quote(real)
    );
    std::fs::write(&path, script)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(path.to_string_lossy().to_string())
}

enum Bp {
    Main,
    Probe(usize),
    UbsanReport,
    /// `exit`: its argument is the exit status, which is not seen once GDB has let go.
    Exit,
    LeakCheck,
}

/// Wait until process `pid`, which is not a child of this one, is gone.
fn wait_gone(pid: i32, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        // Ended but not collected by its parent yet: as good as gone.
        let zombie = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| s.rsplit_once(')').map(|(_, rest)| rest.trim_start().starts_with('Z')))
            .unwrap_or(false);
        if !alive || zombie {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub struct QemuGuard(Option<Child>);

impl QemuGuard {
    /// How the emulator ended, if it has (it is given a moment to).
    fn ending(&mut self) -> Option<std::process::ExitStatus> {
        let child = self.0.as_mut()?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                _ => return None,
            }
        }
    }
}

/// Record how the program ended from a stop for which `Stop::exited` is true.
fn record_exit(stop: &Stop, qemu: &mut QemuGuard, outcome: &mut RunOutcome) {
    use std::os::unix::process::ExitStatusExt;
    match stop.reason.as_str() {
        "exited-signalled" => {
            outcome.status = "signaled".into();
            outcome.signal = stop.signal.clone();
        }
        // The emulator went away together with the program, which is what it does when
        // a signal ends the program: its own exit status says which.
        "exited-unreported" => match qemu.ending() {
            Some(status) => match status.signal() {
                Some(signal) => {
                    outcome.status = "signaled".into();
                    outcome.signal = Some(crate::serve::signal_name(signal));
                }
                None => {
                    outcome.status = "exited".into();
                    outcome.exit_code = status.code();
                }
            },
            None => {
                outcome.status = "exited".into();
                outcome.exit_code = stop.exit_code;
                outcome.notes.push("the program is gone, but the debugger was not told how it ended".into());
            }
        },
        _ => {
            outcome.status = "exited".into();
            outcome.exit_code = Some(stop.exit_code.unwrap_or(0));
        }
    }
}

impl Drop for QemuGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn user_frames(frames: &[Frame]) -> impl Iterator<Item = &Frame> {
    frames.iter().filter(|f| f.file.as_deref().map(|p| !p.contains("/compiler-rt/") && !p.contains("/libsanitizer/")).unwrap_or(false))
}

/// Locals of the innermost few frames that have source, as `locals` finding frames.
fn capture_locals(gdb: &mut Gdb, frames: &[Frame], max_frames: usize) -> Vec<NewFrame> {
    let mut out = Vec::new();
    let levels: Vec<Frame> = user_frames(frames).take(max_frames).cloned().collect();
    for frame in levels {
        for (name, value) in gdb.frame_variables(frame.level) {
            out.push(NewFrame {
                stack: "locals".into(),
                function: frame.func.clone(),
                file: frame.file.clone(),
                line: frame.line,
                note: Some(format!("{name} = {value}")),
                ..Default::default()
            });
            if out.len() >= 80 {
                return out;
            }
        }
    }
    out
}

fn backtrace_frames(stack: &str, frames: &[Frame]) -> Vec<NewFrame> {
    frames
        .iter()
        .map(|f| NewFrame {
            stack: stack.into(),
            function: f.func.clone(),
            file: f.file.clone(),
            line: f.line,
            addr: f.addr,
            module: f.module.clone(),
            note: None,
        })
        .collect()
}

/// A finding for a program that is still running when it should not be, with the stack it
/// was interrupted in when one can be read. `what` begins the message.
fn hang_finding(gdb: &mut Gdb, remote: bool, rule: &str, what: &str) -> NewFinding {
    let frames = if remote {
        Vec::new()
    } else {
        gdb.interrupt();
        match gdb.wait_stop(Duration::from_secs(5)) {
            Ok(Some(_)) => gdb.backtrace(48),
            _ => Vec::new(),
        }
    };
    let top = user_frames(&frames).next().or(frames.first()).cloned().unwrap_or_default();
    let mut finding_frames = backtrace_frames("hang", &frames);
    finding_frames.extend(capture_locals(gdb, &frames, 3));
    NewFinding {
        facet: "hang".into(),
        rule: rule.into(),
        severity: "error".into(),
        message: if frames.is_empty() {
            format!(
                "{what}; the program could not be interrupted to read its stack{}",
                if remote { " (the emulator's gdbstub does not support interrupts)" } else { "" }
            )
        } else {
            format!("{what}; interrupted in {}", top.func.clone().unwrap_or_else(|| "?".into()))
        },
        file: top.file.clone(),
        line: top.line,
        function: top.func.clone(),
        frames: finding_frames,
        ..Default::default()
    }
}

/// Send a signal to the program GDB is running: the process itself, or the emulator,
/// which hands the signal on to the program inside it.
fn signal_program(gdb: &Gdb, signal: i32) {
    if let Some(pid) = gdb.stub_pid.or(gdb.inferior_pid) {
        unsafe {
            libc::kill(pid, signal);
        }
    }
}

/// The command that resumes the program after a stop. GDB keeps some signals from the
/// program (SIGINT, for one), so the signal abyss sent to end a served run is handed over
/// by name.
fn resume_command(driver: Option<&Driver>, stop: &Stop) -> String {
    if let (Some(driver), "signal-received", Some(signal)) = (driver, stop.reason.as_str(), stop.signal.as_deref()) {
        if driver.stop_requested() && driver.stop_signal().1 == signal {
            return format!("-interpreter-exec console \"signal {signal}\"");
        }
    }
    "-exec-continue".to_string()
}

/// Record how a served run went and name its outcome: a program that ended because it was
/// asked to is `stopped`, whether it exited or the signal itself ended it.
pub fn apply_served(outcome: &mut RunOutcome, served: Served) {
    let by_stop_signal = outcome.status == "signaled" && outcome.signal.as_deref() == Some(served.stop_signal.as_str());
    if served.stop_ms.is_some() {
        if outcome.status == "exited" || by_stop_signal {
            outcome.status = "stopped".into();
        }
    } else if outcome.status == "exited" && served.client.is_none() {
        // With a client this needs no remark: the client may be what told it to end.
        let after = outcome.duration_ms as f64 / 1000.0;
        outcome.notes.push(if served.ready_ms.is_none() && outcome.exit_code == Some(0) {
            format!(
                "the program ended by itself after {after:.1}s, before it was ready. If it puts itself in the \
                 background, start it with its foreground option: abyss follows only the process it starts"
            )
        } else {
            format!("the program ended by itself after {after:.1}s, before abyss asked it to stop")
        });
    }
    outcome.notes.extend(served.notes.iter().cloned());
    outcome.served = Some(served);
}

/// A program loaded into GDB and ready to run.
pub struct Started {
    pub gdb: Gdb,
    /// Keeps the emulator alive for remote targets; dropping it kills the emulator.
    pub qemu: QemuGuard,
    pub stdout_path: PathBuf,
    pub stderr_path: PathBuf,
    /// True when GDB is connected to an emulator's gdbstub rather than running the
    /// program itself: start with `-exec-continue`, and interrupts are unavailable.
    pub remote: bool,
    /// Breakpoint at the start of the leak check, when leaks are looked for.
    pub leak_check: Option<i64>,
    /// Where the emulator logs the system calls of the program, when a probe asks for
    /// them: under an emulator they are read from there and not through GDB.
    pub syscall_log: Option<PathBuf>,
}

/// Start GDB, load the program and get it ready to run: arguments, environment and
/// output redirection for a native run, or the emulator and the remote connection.
pub fn start(req: &RunRequest) -> Result<Started> {
    std::fs::create_dir_all(&req.scratch).with_context(|| format!("creating {}", req.scratch.display()))?;
    let stdout_path = req.scratch.join("stdout");
    let stderr_path = req.scratch.join("stderr");
    let remote = matches!(req.launcher, Launcher::Qemu { .. });
    let symbolizer = match (&req.launcher, &req.symbolizer) {
        (Launcher::Qemu { sysroot: Some(sysroot), .. }, Some(real)) => {
            Some(guest_symbolizer(&req.scratch, real, sysroot).unwrap_or_else(|_| real.clone()))
        }
        (_, other) => other.clone(),
    };
    let mut gdb = Gdb::spawn(&req.gdb)?;
    gdb.cmd(&format!("-file-exec-and-symbols {}", crate::mi::quote(&req.program.to_string_lossy())))
        .map_err(|e| anyhow!("gdb cannot load {}: {e}", req.program.display()))?;
    // Leaks can be looked for only where GDB can be told when to let go: the program
    // must have the leak check in it, under its name. (Not under an emulator, which
    // gives LeakSanitizer no ptrace at all.)
    let mut leak_check = None;
    if req.leaks && !remote {
        if let Ok(r) = gdb.cmd(&format!("-break-insert {LEAK_CHECK}")) {
            leak_check = r.data.get("bkpt").filter(|b| b.str("pending").is_none()).and_then(|b| b.int("number"));
        }
    }
    let env = sanitizer_env(req, &req.scratch, symbolizer.as_deref(), leak_check.is_some());
    let syscall_log = (remote && req.probes.iter().any(|p| p.syscalls.is_some())).then(|| req.scratch.join("syscalls.log"));

    let mut qemu = QemuGuard(None);
    match &req.launcher {
        Launcher::Native => {
            gdb.cmd(&format!("-environment-cd {}", crate::mi::quote(&req.cwd.to_string_lossy())))?;
            for (name, value) in &env {
                gdb.cmd(&format!("-gdb-set environment {name}={value}"))?;
            }
            // The program is started through a shell, which applies the redirections.
            let mut line: Vec<String> = req.args.iter().map(|a| shell_quote(a)).collect();
            line.push(format!("> {}", shell_quote(&stdout_path.to_string_lossy())));
            line.push(format!("2> {}", shell_quote(&stderr_path.to_string_lossy())));
            match &req.stdin {
                Some(input) => line.push(format!("< {}", shell_quote(&input.to_string_lossy()))),
                None => line.push("< /dev/null".into()),
            }
            gdb.cmd(&format!("-exec-arguments {}", line.join(" ")))?;
        }
        Launcher::Qemu { qemu: emulator, sysroot } => {
            let port = free_port()?;
            let mut cmd = Command::new(emulator);
            cmd.arg("-g").arg(port.to_string());
            if let Some(log) = &syscall_log {
                cmd.arg("-strace").arg("-D").arg(log);
            }
            if let Some(s) = sysroot {
                cmd.arg("-L").arg(s);
            }
            cmd.arg(&req.program).args(&req.args).current_dir(&req.cwd);
            for (name, value) in &env {
                cmd.env(name, value);
            }
            cmd.stdout(std::fs::File::create(&stdout_path)?).stderr(std::fs::File::create(&stderr_path)?);
            match &req.stdin {
                Some(input) => cmd.stdin(std::fs::File::open(input)?),
                None => cmd.stdin(Stdio::null()),
            };
            let child = cmd.spawn().with_context(|| format!("starting {emulator}"))?;
            gdb.stub_pid = Some(child.id() as i32);
            qemu.0 = Some(child);
            if let Some(s) = sysroot {
                gdb.cmd(&format!("-gdb-set sysroot {s}"))?;
            }
            // The emulator needs a moment to open its port.
            let mut connected = Err(anyhow!("never tried"));
            for _ in 0..50 {
                connected = gdb.cmd_timeout(&format!("-target-select remote 127.0.0.1:{port}"), Duration::from_secs(20)).map(|_| ());
                if connected.is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            connected.map_err(|e| anyhow!("gdb could not connect to the emulator's gdbstub: {e}"))?;
            // Connecting leaves a stop event behind; it is not news.
            let _ = gdb.wait_stop(Duration::from_millis(200));
        }
    }
    Ok(Started { gdb, qemu, stdout_path, stderr_path, remote, leak_check, syscall_log })
}

/// A profile taken by interrupting the program at a fixed interval and reading its stack.
/// Far slower and coarser than `perf`, but it works wherever GDB does -- including a
/// program running in an emulator, where the host's performance counters say nothing
/// about the guest.
#[derive(Debug, Clone, Default)]
pub struct SampledRun {
    pub outcome: RunOutcome,
    /// One entry per sample: (thread, frames leaf first).
    pub samples: Vec<(i64, Vec<Frame>)>,
}

pub fn sample_run(req: &RunRequest, interval: Duration) -> Result<SampledRun> {
    let Started { mut gdb, mut qemu, stdout_path, stderr_path, remote, .. } = start(req)?;
    let mut out = SampledRun::default();
    out.outcome.status = "error".into();
    let started = Instant::now();

    let mut main_bp = None;
    if let Ok(r) = gdb.cmd("-break-insert -t -f main") {
        main_bp = r.data.get("bkpt").and_then(|b| b.int("number"));
    }
    let launch = if remote { "-exec-continue" } else { "-exec-run" };
    gdb.cmd_timeout(launch, Duration::from_secs(60)).map_err(|e| anyhow!("could not start the program: {e}"))?;
    let deadline = started + req.timeout;
    let mut modules_seen = false;
    let mut driver = req.serve.as_ref().map(|s| Driver::new(s, &req.cwd, &req.scratch));

    loop {
        let now = Instant::now();
        let wait = match driver.as_mut() {
            Some(d) => {
                match d.step(gdb.stub_pid.or(gdb.inferior_pid)) {
                    Step::Wait => {}
                    Step::Stop => signal_program(&gdb, d.stop_signal().0),
                    Step::GiveUp => {
                        out.outcome.status = "timeout".into();
                        out.outcome.notes.push(format!("the program was still running {:.0}s after {} and was ended", req.serve.as_ref().map(|s| s.grace.as_secs_f64()).unwrap_or(0.0), d.stop_signal().1));
                        break;
                    }
                }
                interval
            }
            None if now >= deadline => {
                out.outcome.status = "timeout".into();
                out.outcome.notes.push(format!("stopped sampling after {:.0}s (--timeout)", req.timeout.as_secs_f64()));
                break;
            }
            None => interval.min(deadline - now),
        };
        // No samples while the program shuts down: the interrupt that takes a sample
        // could not be told from a stop signal of the same kind.
        let draining = driver.as_ref().is_some_and(|d| d.stop_requested());
        let stop = match gdb.wait_stop(wait) {
            Ok(Some(stop)) => stop,
            Ok(None) if draining => continue,
            Ok(None) => {
                gdb.interrupt();
                match gdb.wait_stop(Duration::from_secs(5)) {
                    Ok(Some(stop)) => stop,
                    _ => {
                        out.outcome.notes.push("the program did not respond to an interrupt".into());
                        break;
                    }
                }
            }
            Err(e) => {
                out.outcome.notes.push(format!("lost gdb: {e}"));
                break;
            }
        };
        if stop.exited() {
            record_exit(&stop, &mut qemu, &mut out.outcome);
            break;
        }
        if !modules_seen {
            modules_seen = collect_modules(&mut gdb, &mut out.outcome);
        }
        let resume = resume_command(driver.as_ref(), &stop);
        let ours = resume == "-exec-continue" && stop.reason == "signal-received" && stop.signal.as_deref() == Some("SIGINT");
        let at_main = stop.reason == "breakpoint-hit" && stop.breakpoint == main_bp;
        if at_main {
            let value = gdb.eval("(unsigned long)&main");
            out.outcome.main_addr = value.split_whitespace().next().and_then(|v| v.parse::<u64>().ok());
        } else if ours || stop.reason.is_empty() {
            let frames = gdb.backtrace(64);
            if !frames.is_empty() {
                out.samples.push((stop.thread.unwrap_or(1), frames));
            }
        } else if stop.reason == "signal-received" && FATAL_SIGNALS.contains(&stop.signal.as_deref().unwrap_or("")) {
            out.outcome.status = "signaled".into();
            out.outcome.signal = stop.signal.clone();
            break;
        }
        // Our own SIGINT must not reach the program.
        let resume = if ours { "-interpreter-exec console \"signal 0\"".to_string() } else { resume };
        if let Err(e) = gdb.cmd_timeout(&resume, Duration::from_secs(30)) {
            out.outcome.notes.push(format!("could not continue: {e}"));
            break;
        }
    }
    out.outcome.duration_ms = started.elapsed().as_millis() as u64;
    gdb.shutdown();
    drop(qemu);
    if let Some(driver) = driver {
        apply_served(&mut out.outcome, driver.finish());
    }
    out.outcome.stdout_tail = tail(&stdout_path, 4000);
    out.outcome.stderr_tail = tail(&stderr_path, 4000);
    Ok(out)
}

pub fn record_run(req: &RunRequest) -> Result<RunOutcome> {
    let Started { mut gdb, mut qemu, stdout_path, stderr_path, remote, leak_check, syscall_log } = start(req)?;
    let mut outcome = RunOutcome { status: "error".into(), ..Default::default() };
    let started = Instant::now();

    // Breakpoints: one on main to learn the load addresses, one per probe, and one on the
    // hook UBSan calls for each report, so a report can be paired with the live state.
    let mut bps: Vec<(i64, Bp)> = Vec::new();
    if let Ok(r) = gdb.cmd("-break-insert -t -f main") {
        if let Some(n) = r.data.get("bkpt").and_then(|b| b.int("number")) {
            bps.push((n, Bp::Main));
        }
    }
    // Catchpoints of the probes that record system calls, and for each thread the call
    // it is in: (probe, index of its hit), to be completed when the call returns. Under
    // an emulator the calls come from its log afterwards; GDB only says which calls the
    // names and groups stand for.
    let mut catches: Vec<(i64, usize)> = Vec::new();
    let mut in_call: std::collections::HashMap<i64, (usize, usize)> = std::collections::HashMap::new();
    let mut logged: Vec<(usize, Vec<(String, i64)>)> = Vec::new();
    for (i, spec) in req.probes.iter().enumerate() {
        let mut result = ProbeResult { spec: spec.clone(), hits: Vec::new(), total_hits: 0, truncated: false, error: None };
        if let Some(names) = &spec.syscalls {
            // MI has no command for this one; the console command says which number it got.
            match gdb.console(&format!("catch syscall {}", names.join(" "))) {
                Ok(said) => match said.split("Catchpoint ").nth(1).and_then(|rest| rest.split_whitespace().next()?.parse::<i64>().ok()) {
                    Some(n) if syscall_log.is_some() => {
                        let _ = gdb.cmd(&format!("-break-delete {n}"));
                        logged.push((i, syscall::catch_names(&said)));
                    }
                    Some(n) => catches.push((n, i)),
                    None => result.error = Some(format!("gdb did not say which catchpoint it made: {}", said.trim())),
                },
                Err(e) => result.error = Some(e.to_string()),
            }
            outcome.probes.push(result);
            continue;
        }
        let condition = spec.condition.as_ref().map(|c| format!("-c {} ", crate::mi::quote(c))).unwrap_or_default();
        match gdb.cmd(&format!("-break-insert -f {condition}{}", crate::mi::quote(&spec.location))) {
            Ok(r) => match r.data.get("bkpt") {
                Some(b) => {
                    if b.str("pending").is_some() {
                        result.error = Some(format!("`{}` does not name a location in the program (no such file:line or function)", spec.location));
                    }
                    if let Some(n) = b.int("number") {
                        bps.push((n, Bp::Probe(i)));
                    }
                }
                None => result.error = Some("gdb did not create a breakpoint".into()),
            },
            Err(e) => result.error = Some(e.to_string()),
        }
        outcome.probes.push(result);
    }
    if let Ok(r) = gdb.cmd("-break-insert -f __ubsan_on_report") {
        if let Some(b) = r.data.get("bkpt") {
            if let Some(n) = b.int("number") {
                bps.push((n, Bp::UbsanReport));
            }
        }
    }
    if let Some(n) = leak_check {
        bps.push((n, Bp::LeakCheck));
        if let Ok(r) = gdb.cmd("-break-insert -f exit") {
            if let Some(n) = r.data.get("bkpt").and_then(|b| b.int("number")) {
                bps.push((n, Bp::Exit));
            }
        }
    }
    // The status the program passed to `exit`, and the process GDB let go of so that
    // its leak check could run.
    let mut exit_status: Option<i32> = None;
    let mut let_go: Option<i32> = None;

    let launch = if remote { "-exec-continue" } else { "-exec-run" };
    gdb.cmd_timeout(launch, Duration::from_secs(60)).map_err(|e| anyhow!("could not start the program: {e}"))?;

    let deadline = started + req.timeout;
    let mut ubsan_locals: Vec<Vec<NewFrame>> = Vec::new();
    let mut crash: Option<(Stop, Vec<Frame>, Vec<NewFrame>, Option<String>)> = None;
    let mut modules_seen = false;
    let mut driver = req.serve.as_ref().map(|s| Driver::new(s, &req.cwd, &req.scratch));

    loop {
        // A served program has no deadline of its own; its schedule says when it is asked
        // to stop, and how long it may take over that.
        let wait = match driver.as_mut() {
            Some(d) => {
                match d.step(gdb.stub_pid.or(gdb.inferior_pid)) {
                    Step::Wait => {}
                    Step::Stop => signal_program(&gdb, d.stop_signal().0),
                    Step::GiveUp => {
                        let what = format!(
                            "still running {:.1}s after {} asked it to stop",
                            req.serve.as_ref().map(|s| s.grace.as_secs_f64()).unwrap_or(0.0),
                            d.stop_signal().1
                        );
                        outcome.findings.push(hang_finding(&mut gdb, remote, "stop-timeout", &what));
                        outcome.status = "timeout".into();
                        break;
                    }
                }
                Duration::from_millis(100)
            }
            None => deadline.saturating_duration_since(Instant::now()),
        };
        let stop = match gdb.wait_stop(wait) {
            Ok(Some(stop)) => stop,
            Ok(None) if driver.is_some() => continue,
            Ok(None) => {
                let what = format!("still running after {:.1}s", req.timeout.as_secs_f64());
                outcome.findings.push(hang_finding(&mut gdb, remote, "timeout", &what));
                outcome.status = "timeout".into();
                break;
            }
            Err(e) => {
                outcome.notes.push(format!("lost gdb: {e}"));
                break;
            }
        };

        if stop.exited() {
            record_exit(&stop, &mut qemu, &mut outcome);
            break;
        }

        if !modules_seen {
            modules_seen = collect_modules(&mut gdb, &mut outcome);
        }

        match stop.reason.as_str() {
            "breakpoint-hit" => {
                let kind = stop.breakpoint.and_then(|n| bps.iter().find(|(id, _)| *id == n)).map(|(_, k)| k);
                match kind {
                    Some(Bp::Main) => {
                        outcome.main_addr = stop.frame.as_ref().and_then(|f| f.addr);
                        let value = gdb.eval("(unsigned long)&main");
                        if let Some(addr) = value.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                            outcome.main_addr = Some(addr);
                        }
                    }
                    Some(Bp::Probe(i)) => {
                        let i = *i;
                        let values: Vec<String> = req.probes[i].exprs.iter().map(|e| gdb.eval(e)).collect();
                        let probe = &mut outcome.probes[i];
                        probe.total_hits += 1;
                        probe.hits.push(Hit { thread: stop.thread.unwrap_or(1), values });
                        if probe.hits.len() >= req.max_hits {
                            probe.truncated = true;
                            if let Some(n) = stop.breakpoint {
                                let _ = gdb.cmd(&format!("-break-disable {n}"));
                            }
                        }
                    }
                    Some(Bp::UbsanReport) => {
                        let frames = gdb.backtrace(24);
                        ubsan_locals.push(capture_locals(&mut gdb, &frames, 1));
                        if ubsan_locals.len() >= 20 {
                            if let Some(n) = stop.breakpoint {
                                let _ = gdb.cmd(&format!("-break-disable {n}"));
                            }
                        }
                    }
                    Some(Bp::Exit) => {
                        // The first argument, wherever this machine passes it.
                        let mut value = gdb.eval("(int)$rdi");
                        if value.starts_with("<error") || value.is_empty() {
                            value = gdb.eval("(int)$a0");
                        }
                        exit_status = value.split_whitespace().next().and_then(|v| v.parse::<i32>().ok()).or(exit_status);
                    }
                    Some(Bp::LeakCheck) => {
                        let pid = gdb.inferior_pid;
                        match gdb.cmd_timeout("-target-detach", Duration::from_secs(10)) {
                            Ok(_) => let_go = pid,
                            Err(e) => outcome.notes.push(format!("could not let go of the program for its leak check: {e}")),
                        }
                        if let_go.is_some() {
                            break;
                        }
                    }
                    None => {}
                }
            }
            "signal-received" => {
                let signal = stop.signal.clone().unwrap_or_default();
                if FATAL_SIGNALS.contains(&signal.as_str()) {
                    let frames = gdb.backtrace(48);
                    let locals = capture_locals(&mut gdb, &frames, 4);
                    let fault = if signal == "SIGSEGV" || signal == "SIGBUS" {
                        let v = gdb.eval("$_siginfo._sifields._sigfault.si_addr");
                        (!v.starts_with("<error")).then_some(v)
                    } else {
                        None
                    };
                    crash = Some((stop, frames, locals, fault));
                    outcome.status = "signaled".into();
                    outcome.signal = Some(signal);
                    break;
                }
                // Anything else is the program's own business: deliver it and go on.
            }
            "syscall-entry" => {
                let thread = stop.thread.unwrap_or(1);
                if let Some(&(catchpoint, i)) = stop.breakpoint.and_then(|n| catches.iter().find(|(id, _)| *id == n)) {
                    let probe = &mut outcome.probes[i];
                    if probe.hits.len() >= req.max_hits {
                        probe.truncated = true;
                        let _ = gdb.cmd(&format!("-break-delete {catchpoint}"));
                    } else {
                        let name = syscall_name(&stop);
                        let call = match syscall_registers(&stop) {
                            Some((arguments, _)) => match syscall::parse_values(&gdb.eval(arguments)) {
                                Some(values) => syscall::call_text(&name, &values, |address| {
                                    syscall::quoted(&gdb.eval(&format!("(char *){address}")))
                                }),
                                None => format!("{name}(?)"),
                            },
                            None => format!("{name}(?)"),
                        };
                        let gone = syscall::never_returns(&name);
                        let probe = &mut outcome.probes[i];
                        probe.total_hits += 1;
                        probe.hits.push(Hit {
                            thread,
                            values: vec![call, if gone { syscall::ENDS.into() } else { syscall::NO_RETURN.into() }],
                        });
                        if !gone {
                            in_call.insert(thread, (i, probe.hits.len() - 1));
                        }
                    }
                }
            }
            "syscall-return" => {
                if let Some((i, hit)) = in_call.remove(&stop.thread.unwrap_or(1)) {
                    let value = syscall_registers(&stop).and_then(|(_, result)| gdb.eval(result).trim().parse::<i64>().ok());
                    outcome.probes[i].hits[hit].values[1] = match value {
                        Some(v) => syscall::result_text(&syscall_name(&stop), v),
                        None => syscall::UNCERTAIN.into(),
                    };
                }
            }
            _ => {}
        }
        if let Err(e) = gdb.cmd_timeout(&resume_command(driver.as_ref(), &stop), Duration::from_secs(30)) {
            outcome.notes.push(format!("could not continue: {e}"));
            break;
        }
    }
    gdb.shutdown();
    drop(qemu);
    if let Some(log) = &syscall_log {
        read_syscall_log(log, &logged, req.max_hits, &mut outcome.probes);
        // The calls are in the report now; the log can be very long.
        let _ = std::fs::remove_file(log);
    }
    if let Some(pid) = let_go {
        // The program is on its own now: the leak check, then the rest of its exit.
        let limit = deadline.saturating_duration_since(Instant::now()).max(Duration::from_secs(30));
        if wait_gone(pid, limit) {
            outcome.status = "exited".into();
            outcome.exit_code = exit_status;
            if exit_status.is_none() {
                outcome.notes.push("the program ended after the debugger let go of it for the leak check; its exit status was not seen".into());
            }
        } else {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            outcome.status = "timeout".into();
            outcome.notes.push(format!("still running {:.0}s after its leak check began; ended it", limit.as_secs_f64()));
        }
    }
    outcome.duration_ms = started.elapsed().as_millis() as u64;
    if let Some(driver) = driver {
        apply_served(&mut outcome, driver.finish());
    }

    outcome.stdout_tail = tail(&stdout_path, 4000);
    // The emulator announces on stderr that the debugger ended it; that is not output of
    // the program.
    outcome.stderr_tail = tail(&stderr_path, 4000)
        .lines()
        .filter(|l| !l.contains("QEMU: Terminated via GDBstub"))
        .map(|l| format!("{l}\n"))
        .collect();

    // Sanitizer reports, from the log files (log_path) or, failing that, stderr.
    let mut logs = String::new();
    if let Ok(entries) = std::fs::read_dir(&req.scratch) {
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                name.starts_with("asan.") || name.starts_with("ubsan.") || name.starts_with("tsan.")
            })
            .collect();
        paths.sort();
        for p in paths {
            logs.push_str(&std::fs::read_to_string(&p).unwrap_or_default());
            logs.push('\n');
        }
    }
    if logs.trim().is_empty() {
        logs = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    }
    let reports = sanitizer::parse_reports(&logs);
    let mut ubsan_index = 0;
    let mut sanitizer_abort = false;
    for report in reports {
        let facet = report.facet.clone();
        let mut finding = report.into_finding(None, None);
        match facet.as_str() {
            "ubsan" => {
                if let Some(locals) = ubsan_locals.get(ubsan_index) {
                    finding.frames.extend(locals.iter().cloned());
                }
                ubsan_index += 1;
            }
            "asan" => {
                // ASan aborts at its first error: the crash state GDB captured belongs to it.
                if let Some((_, frames, locals, _)) = &crash {
                    if !sanitizer_abort {
                        finding.frames.extend(locals.iter().cloned());
                        let _ = frames;
                    }
                }
                sanitizer_abort = true;
            }
            _ => {}
        }
        outcome.findings.push(finding);
    }

    if let Some((stop, frames, locals, fault)) = crash {
        if sanitizer_abort && stop.signal.as_deref() == Some("SIGABRT") {
            outcome.status = "sanitizer".into();
        } else {
            let top = user_frames(&frames).next().or(frames.first()).cloned().unwrap_or_default();
            let signal = stop.signal.clone().unwrap_or_else(|| "signal".into());
            // A program counter outside every module means control flow itself was
            // corrupted; say so instead of presenting garbage frames as a stack.
            let wild = frames.first().map(|f| f.func.is_none() && f.module.is_none()).unwrap_or(true);
            let mut message = if wild {
                format!(
                    "{signal}: execution reached {:#x}, which is not inside any loaded module (wild jump or \
                     corrupted return address); the stack below is not reliable",
                    frames.first().and_then(|f| f.addr).unwrap_or(0)
                )
            } else {
                format!("{signal} in {}", top.func.clone().unwrap_or_else(|| "?".into()))
            };
            if let (false, Some(addr)) = (wild, &fault) {
                message.push_str(&format!(" (fault address {addr})"));
            }
            let mut finding_frames = backtrace_frames("crash", &frames);
            finding_frames.extend(locals);
            outcome.findings.push(NewFinding {
                facet: "crash".into(),
                rule: signal,
                severity: "error".into(),
                message,
                file: top.file.clone(),
                line: top.line,
                function: top.func.clone(),
                frames: finding_frames,
                ..Default::default()
            });
        }
    } else if outcome.status == "exited" && outcome.findings.iter().any(|f| f.facet == "tsan" || f.facet == "asan") {
        outcome.status = "sanitizer".into();
    }
    Ok(outcome)
}

/// The name GDB gives the system call of a stop, or its number where it has none.
fn syscall_name(stop: &Stop) -> String {
    match stop.raw.str("syscall-name") {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => format!("syscall_{}", stop.raw.int("syscall-number").unwrap_or(-1)),
    }
}

/// The registers with the arguments and the result, for the architecture of the stop.
fn syscall_registers(stop: &Stop) -> Option<(&'static str, &'static str)> {
    syscall::registers(stop.raw.get("frame")?.str("arch")?)
}

/// Fill the probes of system calls of a program that ran in an emulator from the log
/// the emulator kept. Each probe has the calls GDB listed for its names; none listed
/// means every call.
fn read_syscall_log(path: &Path, logged: &[(usize, Vec<(String, i64)>)], max_hits: usize, probes: &mut [ProbeResult]) {
    use std::io::BufRead;
    let Ok(file) = std::fs::File::open(path) else {
        for (i, _) in logged {
            probes[*i].error = Some("the emulator kept no log of system calls (its -strace and -D options)".into());
        }
        return;
    };
    let selects = |names: &[(String, i64)], name: &str| names.is_empty() || names.iter().any(|(n, _)| n == name);
    let numbers: Vec<(String, i64)> = logged.iter().flat_map(|(_, names)| names.iter().cloned()).collect();
    // How many calls each probe has taken, and whether it had to leave one.
    let taken = std::cell::RefCell::new(vec![(0usize, false); logged.len()]);
    let mut log = syscall::EmulatorLog::new(&numbers, |name| {
        let mut taken = taken.borrow_mut();
        let mut kept = false;
        for (slot, (_, names)) in taken.iter_mut().zip(logged) {
            if selects(names, name) {
                if slot.0 < max_hits {
                    slot.0 += 1;
                    kept = true;
                } else {
                    slot.1 = true;
                }
            }
        }
        kept
    });
    for line in std::io::BufReader::new(file).lines() {
        let Ok(line) = line else { break };
        log.line(&line);
        // Every probe has its fill and their calls have their results: the rest of a
        // long log changes nothing.
        if log.waiting() == 0 && taken.borrow().iter().all(|(_, full)| *full) {
            break;
        }
    }
    let calls = log.finish();
    for (slot, (i, names)) in logged.iter().enumerate() {
        let probe = &mut probes[*i];
        for call in calls.iter().filter(|c| selects(names, &c.name)).take(max_hits) {
            probe.hits.push(Hit { thread: call.thread, values: vec![call.call.clone(), call.result.clone()] });
        }
        probe.total_hits = probe.hits.len();
        probe.truncated = taken.borrow()[slot].1;
    }
}

/// Shared libraries loaded so far. Returns false when the list is not available yet.
fn collect_modules(gdb: &mut Gdb, outcome: &mut RunOutcome) -> bool {
    let Ok(record) = gdb.cmd("-file-list-shared-libraries") else { return false };
    let libs = record.data.list("shared-libraries");
    if libs.is_empty() {
        return false;
    }
    outcome.modules.clear();
    for lib in libs {
        let path = lib.str("host-name").or_else(|| lib.str("target-name")).unwrap_or("").to_string();
        let from = lib.list("ranges").first().and_then(|r| r.addr("from"));
        if let (false, Some(range_start)) = (path.is_empty(), from) {
            outcome.modules.push(Module { path, range_start });
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_probe_specs() {
        let p = ProbeSpec::parse("vec.c:35: i, sum, a->data[i] if i > 100").unwrap();
        assert_eq!(p.location, "vec.c:35");
        assert_eq!(p.exprs, ["i", "sum", "a->data[i]"]);
        assert_eq!(p.condition.as_deref(), Some("i > 100"));

        let p = ProbeSpec::parse("vec_dot").unwrap();
        assert_eq!((p.location.as_str(), p.exprs.len(), p.condition), ("vec_dot", 0, None));

        let p = ProbeSpec::parse("main.c:20: f(a, b), s[1], \"x,y\"").unwrap();
        assert_eq!(p.exprs, ["f(a, b)", "s[1]", "\"x,y\""]);
        assert!(ProbeSpec::parse(": x").is_err());
    }

    #[test]
    fn quotes_for_the_shell() {
        assert_eq!(shell_quote("plain-arg_1.txt"), "plain-arg_1.txt");
        assert_eq!(shell_quote("two words"), "'two words'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
    }
}
