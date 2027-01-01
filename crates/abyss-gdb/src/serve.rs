//! Programs that do not end by themselves: daemons and servers.
//!
//! A run of such a program has a different shape from a run of a program that computes
//! something and exits. It is started, given time to become ready, used by something
//! else for a while, and then asked to stop. This module holds the parts of that which
//! are the same whether the program runs under GDB or under a profiler: how long to
//! serve, the client command that drives it, and how to ask it to stop.
//!
//! [`Driver`] is the schedule: whoever owns the program calls [`Driver::step`] regularly
//! and does what it says. [`supervise`] does that for a plain child process.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// How a long-running program is to be served and stopped.
#[derive(Debug, Clone)]
pub struct Serve {
    /// Serve this long, counted from the moment the program is ready, then stop it. With
    /// a client this is the most the client may take.
    pub limit: Option<Duration>,
    /// The option the limit came from (`--for`, `--timeout`), for messages.
    pub limit_flag: String,
    /// Shell command to run against the program; the program is stopped when it ends.
    pub client: Option<String>,
    /// Without `ready_port`: the program counts as ready this long after its start.
    pub ready_after: Duration,
    /// The program is ready once something accepts connections on this local TCP port.
    pub ready_port: Option<u16>,
    /// Give up waiting for the port after this long.
    pub ready_timeout: Duration,
    /// Signal that asks the program to stop, by number and by name (`SIGTERM`).
    pub stop_signal: i32,
    pub stop_signal_name: String,
    /// How long the program gets to end after the signal.
    pub grace: Duration,
}

impl Serve {
    pub fn new(limit: Option<Duration>, client: Option<String>) -> Serve {
        Serve {
            limit,
            limit_flag: "--for".to_string(),
            client,
            ready_after: Duration::from_secs(1),
            ready_port: None,
            ready_timeout: Duration::from_secs(30),
            stop_signal: libc::SIGTERM,
            stop_signal_name: "SIGTERM".to_string(),
            grace: Duration::from_secs(10),
        }
    }

    /// Set the stop signal from a name such as `INT`, `SIGINT` or `sigusr1`.
    pub fn with_stop_signal(mut self, name: &str) -> Result<Serve> {
        let (number, full) = signal_by_name(name)?;
        self.stop_signal = number;
        self.stop_signal_name = full;
        Ok(self)
    }
}

/// Signal number and canonical name for the signals a program can be asked to stop with.
pub fn signal_by_name(name: &str) -> Result<(i32, String)> {
    let upper = name.to_ascii_uppercase();
    let short = upper.strip_prefix("SIG").unwrap_or(&upper);
    let number = match short {
        "TERM" => libc::SIGTERM,
        "INT" => libc::SIGINT,
        "HUP" => libc::SIGHUP,
        "QUIT" => libc::SIGQUIT,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        _ => bail!("unknown stop signal `{name}` (TERM, INT, HUP, QUIT, USR1, USR2)"),
    };
    Ok((number, format!("SIG{short}")))
}

/// The name of a signal a process was ended by, as GDB spells it.
pub fn signal_name(number: i32) -> String {
    match number {
        libc::SIGTERM => "SIGTERM".to_string(),
        libc::SIGINT => "SIGINT".to_string(),
        libc::SIGHUP => "SIGHUP".to_string(),
        libc::SIGQUIT => "SIGQUIT".to_string(),
        libc::SIGUSR1 => "SIGUSR1".to_string(),
        libc::SIGUSR2 => "SIGUSR2".to_string(),
        libc::SIGKILL => "SIGKILL".to_string(),
        libc::SIGSEGV => "SIGSEGV".to_string(),
        libc::SIGABRT => "SIGABRT".to_string(),
        libc::SIGBUS => "SIGBUS".to_string(),
        libc::SIGFPE => "SIGFPE".to_string(),
        libc::SIGILL => "SIGILL".to_string(),
        other => format!("signal {other}"),
    }
}

/// True if something accepts connections on this local TCP port.
pub fn port_open(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

/// Direct children of a process, from /proc.
pub fn children_of(pid: i32) -> Vec<i32> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return out };
    for entry in entries.flatten() {
        let Some(child) = entry.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else { continue };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else { continue };
        // "pid (name) state ppid ...": the name may itself contain spaces and brackets.
        let after_name = stat.rsplit_once(')').map(|(_, rest)| rest).unwrap_or("");
        if after_name.split_whitespace().nth(1).and_then(|p| p.parse::<i32>().ok()) == Some(pid) {
            out.push(child);
        }
    }
    out.sort_unstable();
    out
}

/// What the client command did.
#[derive(Debug, Clone, Default)]
pub struct ClientOutcome {
    pub command: String,
    pub exit_code: Option<i32>,
    pub duration_ms: u64,
    pub stdout_tail: String,
    pub stderr_tail: String,
    /// The command was still running when the run had to end, and was stopped.
    pub cut_short: bool,
}

/// The client command, running in its own process group so that everything it started
/// can be stopped with it.
pub struct Client {
    child: Child,
    command: String,
    started: Instant,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl Client {
    /// Start `sh -c <command>` in `cwd`. Its output goes to `client.stdout` and
    /// `client.stderr` in `scratch`; `env` is added to its environment.
    pub fn spawn(command: &str, cwd: &Path, scratch: &Path, env: &[(String, String)]) -> Result<Client> {
        use std::os::unix::process::CommandExt;
        std::fs::create_dir_all(scratch)?;
        let stdout = scratch.join("client.stdout");
        let stderr = scratch.join("client.stderr");
        let child = Command::new("sh")
            .arg("-c")
            .arg(command)
            .current_dir(cwd)
            .envs(env.iter().cloned())
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&stdout)?)
            .stderr(std::fs::File::create(&stderr)?)
            .process_group(0)
            .spawn()
            .with_context(|| format!("starting the client command `{command}`"))?;
        Ok(Client { child, command: command.to_string(), started: Instant::now(), stdout, stderr })
    }

    fn outcome(&self, exit_code: Option<i32>, cut_short: bool) -> ClientOutcome {
        ClientOutcome {
            command: self.command.clone(),
            exit_code,
            duration_ms: self.started.elapsed().as_millis() as u64,
            stdout_tail: crate::run::tail(&self.stdout, 2000),
            stderr_tail: crate::run::tail(&self.stderr, 2000),
            cut_short,
        }
    }

    /// The outcome, once the command has finished.
    pub fn poll(&mut self) -> Option<ClientOutcome> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(self.outcome(status.code(), false)),
            _ => None,
        }
    }

    /// Stop the command and everything in its process group.
    pub fn stop(mut self) -> ClientOutcome {
        let group = -(self.child.id() as i32);
        unsafe {
            libc::kill(group, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            if Instant::now() >= deadline {
                unsafe {
                    libc::kill(group, libc::SIGKILL);
                }
                let _ = self.child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.outcome(None, true)
    }
}

/// How serving went, for the record of the run.
#[derive(Debug, Clone, Default)]
pub struct Served {
    /// When the program counted as ready, in milliseconds after its start; `None` if it
    /// never did.
    pub ready_ms: Option<u64>,
    /// When the program was asked to stop; `None` if it ended before that.
    pub stop_ms: Option<u64>,
    pub stop_signal: String,
    /// The program did not end within the grace period after the signal.
    pub ignored_stop: bool,
    pub client: Option<ClientOutcome>,
    pub notes: Vec<String>,
}

impl Served {
    /// How long the program was available between becoming ready and being asked to stop.
    pub fn served_ms(&self) -> Option<u64> {
        Some(self.stop_ms?.saturating_sub(self.ready_ms?))
    }
}

/// What the owner of the program has to do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Nothing; ask again soon.
    Wait,
    /// Send the program the stop signal. Returned once.
    Stop,
    /// The grace period is over and the program is still there. Returned once.
    GiveUp,
}

enum Phase {
    Starting,
    Serving { since: Instant },
    Stopping { since: Instant },
    Over,
}

/// The schedule of one served run: ready, client, stop.
pub struct Driver {
    serve: Serve,
    cwd: PathBuf,
    scratch: PathBuf,
    started: Instant,
    phase: Phase,
    client: Option<Client>,
    served: Served,
}

impl Driver {
    /// `cwd` is where the client command runs, `scratch` where its output is kept.
    pub fn new(serve: &Serve, cwd: &Path, scratch: &Path) -> Driver {
        Driver {
            serve: serve.clone(),
            cwd: cwd.to_path_buf(),
            scratch: scratch.to_path_buf(),
            started: Instant::now(),
            phase: Phase::Starting,
            client: None,
            served: Served { stop_signal: serve.stop_signal_name.clone(), ..Default::default() },
        }
    }

    fn since_start(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn begin_stop(&mut self) -> Step {
        self.phase = Phase::Stopping { since: Instant::now() };
        self.served.stop_ms = Some(self.since_start());
        Step::Stop
    }

    /// True once the stop signal has been asked for.
    pub fn stop_requested(&self) -> bool {
        self.served.stop_ms.is_some()
    }

    pub fn stop_signal(&self) -> (i32, &str) {
        (self.serve.stop_signal, &self.serve.stop_signal_name)
    }

    /// Advance the schedule. `pid` is the process the client is told about (`ABYSS_PID`),
    /// when it is known.
    pub fn step(&mut self, pid: Option<i32>) -> Step {
        match self.phase {
            Phase::Starting => {
                let elapsed = self.started.elapsed();
                let ready = match self.serve.ready_port {
                    Some(port) => port_open(port),
                    None => elapsed >= self.serve.ready_after,
                };
                if !ready {
                    return match self.serve.ready_port {
                        Some(port) if elapsed >= self.serve.ready_timeout => {
                            self.served.notes.push(format!(
                                "nothing accepted connections on port {port} within {:.0}s, so the program was stopped without being used",
                                self.serve.ready_timeout.as_secs_f64()
                            ));
                            self.begin_stop()
                        }
                        _ => Step::Wait,
                    };
                }
                self.served.ready_ms = Some(self.since_start());
                if let Some(command) = self.serve.client.clone() {
                    let env: Vec<(String, String)> = pid.map(|p| ("ABYSS_PID".to_string(), p.to_string())).into_iter().collect();
                    match Client::spawn(&command, &self.cwd, &self.scratch, &env) {
                        Ok(client) => self.client = Some(client),
                        Err(e) => {
                            self.served.notes.push(format!("{e:#}"));
                            return self.begin_stop();
                        }
                    }
                }
                self.phase = Phase::Serving { since: Instant::now() };
                Step::Wait
            }
            Phase::Serving { since } => {
                if let Some(outcome) = self.client.as_mut().and_then(|c| c.poll()) {
                    self.client = None;
                    self.served.client = Some(outcome);
                    return self.begin_stop();
                }
                match self.serve.limit {
                    Some(limit) if since.elapsed() >= limit => {
                        if let Some(client) = self.client.take() {
                            self.served.client = Some(client.stop());
                            self.served.notes.push(format!(
                                "the client command was still running after {:.0}s ({}) and was stopped",
                                limit.as_secs_f64(),
                                self.serve.limit_flag
                            ));
                        }
                        self.begin_stop()
                    }
                    // Neither a client nor a limit: nothing to wait for.
                    None if self.serve.client.is_none() => self.begin_stop(),
                    _ => Step::Wait,
                }
            }
            Phase::Stopping { since } => {
                if since.elapsed() >= self.serve.grace {
                    self.phase = Phase::Over;
                    self.served.ignored_stop = true;
                    Step::GiveUp
                } else {
                    Step::Wait
                }
            }
            Phase::Over => Step::Wait,
        }
    }

    /// The program is gone: settle the client and hand back the record.
    ///
    /// A client that is still running gets a moment to notice, because a client whose job
    /// is to tell the program to shut down ends together with it.
    pub fn finish(mut self) -> Served {
        if let Some(mut client) = self.client.take() {
            let deadline = Instant::now() + Duration::from_secs(2);
            let outcome = loop {
                if let Some(outcome) = client.poll() {
                    break outcome;
                }
                if Instant::now() >= deadline {
                    self.served.notes.push("the program ended while the client command was still running; the client was stopped".to_string());
                    break client.stop();
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            self.served.client = Some(outcome);
        }
        self.served
    }
}

/// Serve a program that is a plain child process (not under GDB): follow the schedule,
/// signal `target()` when it is time to stop, and return the child's exit status.
///
/// `target` names the process that is the program. It is the child itself unless the
/// child is a wrapper such as `perf record`, whose own child is the program. `advertise`
/// overrides the process id the client is told about.
pub fn supervise(
    child: &mut Child,
    serve: &Serve,
    cwd: &Path,
    scratch: &Path,
    target: &dyn Fn(&Child) -> Option<i32>,
    advertise: Option<i32>,
) -> (Option<ExitStatus>, Served) {
    let mut driver = Driver::new(serve, cwd, scratch);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        match driver.step(advertise.or_else(|| target(child))) {
            Step::Wait => std::thread::sleep(Duration::from_millis(25)),
            Step::Stop => {
                if let Some(pid) = target(child) {
                    unsafe {
                        libc::kill(pid, serve.stop_signal);
                    }
                }
            }
            Step::GiveUp => {
                if let Some(pid) = target(child) {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
                // A wrapper gets a moment to finish its own work once the program is gone.
                let deadline = Instant::now() + Duration::from_secs(5);
                let status = loop {
                    if let Ok(Some(status)) = child.try_wait() {
                        break Some(status);
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        break child.wait().ok();
                    }
                    std::thread::sleep(Duration::from_millis(25));
                };
                break status;
            }
        }
    };
    (status, driver.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("abyss-serve-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn quick(limit_ms: Option<u64>, client: Option<&str>) -> Serve {
        let mut serve = Serve::new(limit_ms.map(Duration::from_millis), client.map(str::to_string));
        serve.ready_after = Duration::from_millis(50);
        serve
    }

    fn itself(child: &Child) -> Option<i32> {
        Some(child.id() as i32)
    }

    fn sh(script: &str) -> Child {
        Command::new("sh").args(["-c", script]).stdout(Stdio::null()).spawn().unwrap()
    }

    #[test]
    fn stop_signals_by_name() {
        assert_eq!(signal_by_name("TERM").unwrap(), (libc::SIGTERM, "SIGTERM".to_string()));
        assert_eq!(signal_by_name("sigint").unwrap(), (libc::SIGINT, "SIGINT".to_string()));
        assert_eq!(signal_by_name("SIGUSR1").unwrap().1, "SIGUSR1");
        assert!(signal_by_name("KILL").is_err(), "a program cannot stop cleanly on SIGKILL");
        for name in ["TERM", "INT", "HUP", "QUIT", "USR1", "USR2"] {
            let (number, full) = signal_by_name(name).unwrap();
            assert_eq!(signal_name(number), full);
        }
    }

    #[test]
    fn client_runs_and_its_output_is_kept() {
        let dir = scratch("client");
        let mut client = Client::spawn("echo out; echo err >&2; exit 3", &dir, &dir, &[]).unwrap();
        let outcome = loop {
            if let Some(o) = client.poll() {
                break o;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(outcome.exit_code, Some(3));
        assert_eq!((outcome.stdout_tail.trim(), outcome.stderr_tail.trim()), ("out", "err"));
        assert!(!outcome.cut_short);

        // A client that would run for a long time is stopped together with its children.
        let client = Client::spawn("sleep 300 & sleep 300", &dir, &dir, &[]).unwrap();
        let started = Instant::now();
        let outcome = client.stop();
        assert!(outcome.cut_short && outcome.exit_code.is_none());
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_the_children_of_a_process() {
        let mut parent = sh("sleep 300 & wait");
        let mut found = Vec::new();
        for _ in 0..100 {
            found = children_of(parent.id() as i32);
            if !found.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(found.len(), 1, "the sleep started by the shell");
        assert!(children_of(found[0]).is_empty());
        unsafe {
            libc::kill(found[0], libc::SIGKILL);
        }
        let _ = parent.wait();
    }

    #[test]
    fn serves_for_a_while_then_stops_the_program() {
        let dir = scratch("for");
        // The program ends with status 7 when asked to stop.
        let mut child = sh("trap 'exit 7' TERM; while :; do sleep 0.05; done");
        let (status, served) = supervise(&mut child, &quick(Some(200), None), &dir, &dir, &itself, None);
        assert_eq!(status.and_then(|s| s.code()), Some(7));
        assert!(served.ready_ms.is_some() && served.stop_ms.is_some() && !served.ignored_stop);
        assert!(served.served_ms().unwrap() >= 200, "{served:?}");
        assert!(served.client.is_none() && served.notes.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stops_the_program_when_the_client_is_done() {
        let dir = scratch("while");
        let mut child = sh("trap 'exit 0' TERM; while :; do sleep 0.05; done");
        let pid = child.id();
        let started = Instant::now();
        // No limit is reached: the run ends because the client does.
        let (status, served) = supervise(&mut child, &quick(Some(60_000), Some("echo \"serving $ABYSS_PID\"; exit 4")), &dir, &dir, &itself, None);
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(status.and_then(|s| s.code()), Some(0));
        let client = served.client.expect("the client ran");
        assert_eq!((client.exit_code, client.cut_short), (Some(4), false));
        assert_eq!(client.stdout_tail.trim(), format!("serving {pid}"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_client_that_takes_too_long_is_cut_short() {
        let dir = scratch("limit");
        let mut child = sh("trap 'exit 0' TERM; while :; do sleep 0.05; done");
        let mut serve = quick(Some(250), Some("sleep 300"));
        serve.limit_flag = "--timeout".into();
        let (status, served) = supervise(&mut child, &serve, &dir, &dir, &itself, None);
        assert_eq!(status.and_then(|s| s.code()), Some(0));
        let client = served.client.expect("the client ran");
        assert!(client.cut_short && client.exit_code.is_none());
        assert!(served.notes.iter().any(|n| n.contains("--timeout") && n.contains("was stopped")), "{:?}", served.notes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_program_that_ignores_the_stop_signal_is_reported_and_removed() {
        let dir = scratch("stubborn");
        let mut child = sh("trap '' TERM; while :; do sleep 0.05; done");
        let mut serve = quick(Some(100), None);
        serve.grace = Duration::from_millis(300);
        let (status, served) = supervise(&mut child, &serve, &dir, &dir, &itself, None);
        assert!(served.ignored_stop);
        assert_eq!(status.and_then(|s| s.code()), None, "killed, not exited");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_program_that_ends_by_itself_is_not_asked_to_stop() {
        let dir = scratch("early");
        let mut child = sh("exit 5");
        let (status, served) = supervise(&mut child, &quick(Some(60_000), Some("sleep 300")), &dir, &dir, &itself, None);
        assert_eq!(status.and_then(|s| s.code()), Some(5));
        assert!(served.stop_ms.is_none() && served.ready_ms.is_none() && served.client.is_none(), "{served:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn readiness_can_wait_for_a_port() {
        let dir = scratch("port");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut serve = quick(Some(100), None);
        serve.ready_port = Some(port);
        let mut child = sh("trap 'exit 0' TERM; while :; do sleep 0.05; done");
        let (_, served) = supervise(&mut child, &serve, &dir, &dir, &itself, None);
        assert!(served.ready_ms.is_some() && served.notes.is_empty());

        // Nothing listens: the program is stopped without a client ever starting.
        drop(listener);
        serve.ready_timeout = Duration::from_millis(200);
        serve.client = Some("echo should-not-run".into());
        let mut child = sh("trap 'exit 0' TERM; while :; do sleep 0.05; done");
        let (status, served) = supervise(&mut child, &serve, &dir, &dir, &itself, None);
        assert_eq!(status.and_then(|s| s.code()), Some(0));
        assert!(served.ready_ms.is_none() && served.client.is_none());
        assert!(served.notes.iter().any(|n| n.contains(&format!("port {port}"))), "{:?}", served.notes);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
