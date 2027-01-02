//! Interactive debug sessions for callers that can only issue one command at a time.
//!
//! A session is a small daemon that owns one GDB and listens on a Unix socket. Each
//! request is a list of words (`next`, `print x->len`, `break vec.c:35 if i > 3`) and each
//! reply is a short text: where the program is now, the source line, and what the command
//! asked for. Replies are bounded; nothing scrolls.

use crate::mi::{clip, quote, Frame, Gdb, Stop};
use crate::run::{start, RunRequest, Started};
use anyhow::{anyhow, bail, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    pub ok: bool,
    pub text: String,
    /// The session is over (program exited, or `stop`); the daemon is exiting.
    pub ended: bool,
}

impl Reply {
    fn ok(text: impl Into<String>) -> Reply {
        Reply { ok: true, text: text.into(), ended: false }
    }

    fn err(text: impl Into<String>) -> Reply {
        Reply { ok: false, text: text.into(), ended: false }
    }

    fn to_json(&self) -> String {
        serde_json::json!({ "ok": self.ok, "text": self.text, "ended": self.ended }).to_string()
    }

    fn from_json(line: &str) -> Result<Reply> {
        let v: serde_json::Value = serde_json::from_str(line).context("malformed reply from the session")?;
        Ok(Reply {
            ok: v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false),
            text: v.get("text").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            ended: v.get("ended").and_then(|x| x.as_bool()).unwrap_or(false),
        })
    }
}

pub const HELP: &str = "session commands:
  where                       current location, source line and locals
  break LOC [if COND]         LOC is file:line or a function; tbreak for a one-shot breakpoint
  watch EXPR                  stop when EXPR changes
  breaks | delete N           list or remove breakpoints and watchpoints
  continue [SECONDS]          run until the next stop (waits up to SECONDS, default 10)
  next [N] | step [N]         step over / into, N source lines
  finish                      run until the current function returns; shows the return value
  until LOC                   run until LOC is reached
  wait [SECONDS]              wait for a running program to stop
  interrupt                   stop a running program
  bt [N]                      call stack, innermost N frames (default 20)
  frame N | up | down         select a frame for locals and print
  locals                      arguments and locals of the selected frame
  print EXPR                  evaluate an expression in the selected frame
  x ADDR [BYTES]              memory at ADDR (an expression), default 64 bytes
  threads                     threads and where they are
  gdb COMMAND                 any other GDB command, output clipped
  stop                        end the session";

#[derive(PartialEq)]
enum State {
    Stopped,
    Running,
    Exited,
}

pub struct Session {
    gdb: Gdb,
    _qemu: crate::run::QemuGuard,
    stdout_path: PathBuf,
    stderr_path: PathBuf,
    remote: bool,
    state: State,
    frame: i64,
    last_activity: Instant,
}

fn source_line(frame: &Frame) -> Option<String> {
    let (file, line) = (frame.file.as_ref()?, frame.line?);
    let text = std::fs::read_to_string(file).ok()?;
    text.lines().nth((line - 1).max(0) as usize).map(|l| format!("{line:>5}  {}", l.trim_end()))
}

fn frame_text(frame: &Frame) -> String {
    format!("{} at {}", frame.func.clone().unwrap_or_else(|| format!("{:#x}", frame.addr.unwrap_or(0))), frame.location())
}

impl Session {
    /// Start the program under GDB and run it to `main`.
    pub fn launch(req: &RunRequest) -> Result<(Session, String)> {
        let Started { mut gdb, qemu, stdout_path, stderr_path, remote, .. } = start(req)?;
        let _ = gdb.cmd("-break-insert -t -f main");
        let launch = if remote { "-exec-continue" } else { "-exec-run" };
        gdb.cmd_timeout(launch, Duration::from_secs(60)).map_err(|e| anyhow!("could not start the program: {e}"))?;
        let mut session = Session {
            gdb,
            _qemu: qemu,
            stdout_path,
            stderr_path,
            remote,
            state: State::Running,
            frame: 0,
            last_activity: Instant::now(),
        };
        let first = session.wait(Duration::from_secs(30));
        Ok((session, first.text))
    }

    fn locals_line(&mut self, limit: usize) -> String {
        let vars = self.gdb.frame_variables(self.frame);
        if vars.is_empty() {
            return String::new();
        }
        let shown: Vec<String> = vars.iter().take(limit).map(|(n, v)| format!("{n} = {}", clip(v, 60))).collect();
        let more = if vars.len() > limit { format!(", … {} more (`locals`)", vars.len() - limit) } else { String::new() };
        format!("locals: {}{more}", shown.join(", "))
    }

    fn describe_stop(&mut self, stop: &Stop) -> Reply {
        self.frame = 0;
        if stop.exited() {
            self.state = State::Exited;
            let how = match stop.reason.as_str() {
                "exited-signalled" => format!("killed by {}", stop.signal.clone().unwrap_or_default()),
                "exited-unreported" => "is gone; the debugger was not told how it ended".to_string(),
                _ => format!("exited with status {}", stop.exit_code.unwrap_or(0)),
            };
            let mut text = format!("program {how}; the session is over");
            for (name, path) in [("stdout", &self.stdout_path), ("stderr", &self.stderr_path)] {
                let tail = crate::run::tail(path, 800);
                if !tail.trim().is_empty() {
                    text.push_str(&format!("\n[{name} tail]\n{}", tail.trim_end()));
                }
            }
            return Reply { ok: true, text, ended: true };
        }
        self.state = State::Stopped;
        let frame = stop.frame.clone().unwrap_or_default();
        let why = match stop.reason.as_str() {
            "breakpoint-hit" => format!("breakpoint {}", stop.breakpoint.unwrap_or(0)),
            "end-stepping-range" => "step".to_string(),
            "function-finished" => {
                let value = stop.raw.str("return-value").map(|v| format!(", returned {}", clip(v, 120))).unwrap_or_default();
                format!("function finished{value}")
            }
            "signal-received" => format!("signal {}", stop.signal.clone().unwrap_or_default()),
            "watchpoint-trigger" | "read-watchpoint-trigger" | "access-watchpoint-trigger" => {
                let old = stop.raw.get("value").and_then(|v| v.str("old")).unwrap_or("?");
                let new = stop.raw.get("value").and_then(|v| v.str("new")).unwrap_or("?");
                format!("watchpoint: {} -> {}", clip(old, 80), clip(new, 80))
            }
            "location-reached" => "location reached".to_string(),
            "" => "stopped".to_string(),
            other => other.to_string(),
        };
        let mut text = format!("{why}: {}", frame_text(&frame));
        if let Some(src) = source_line(&frame) {
            text.push('\n');
            text.push_str(&src);
        }
        let locals = self.locals_line(8);
        if !locals.is_empty() {
            text.push('\n');
            text.push_str(&locals);
        }
        Reply::ok(text)
    }

    fn wait(&mut self, timeout: Duration) -> Reply {
        match self.gdb.wait_stop(timeout) {
            Ok(Some(stop)) => self.describe_stop(&stop),
            Ok(None) => {
                self.state = State::Running;
                Reply::ok(format!(
                    "still running after {:.0}s; `wait [seconds]` to keep waiting{}",
                    timeout.as_secs_f64(),
                    if self.remote { "" } else { ", `interrupt` to stop it" }
                ))
            }
            Err(e) => Reply { ok: false, text: format!("lost gdb: {e}"), ended: true },
        }
    }

    fn resume(&mut self, command: &str, timeout: Duration) -> Reply {
        if self.state != State::Stopped {
            return Reply::err("the program is not stopped (`wait` or `interrupt` first)");
        }
        match self.gdb.cmd_timeout(command, Duration::from_secs(30)) {
            Ok(_) => {
                self.state = State::Running;
                self.wait(timeout)
            }
            Err(e) => Reply::err(e.to_string()),
        }
    }

    fn need_stopped(&self) -> Option<Reply> {
        match self.state {
            State::Stopped => None,
            State::Running => Some(Reply::err("the program is running (`wait` or `interrupt` first)")),
            State::Exited => Some(Reply { ok: false, text: "the program has exited".into(), ended: true }),
        }
    }

    /// Execute one command line (already split into words).
    pub fn handle(&mut self, words: &[String]) -> Reply {
        self.last_activity = Instant::now();
        let Some(cmd) = words.first().map(|s| s.as_str()) else { return Reply::ok(HELP) };
        let rest = words[1..].join(" ");
        let number = |default: u64| words.get(1).and_then(|w| w.parse::<u64>().ok()).unwrap_or(default);
        let seconds = |default: f64| {
            Duration::from_secs_f64(words.get(1).and_then(|w| w.parse::<f64>().ok()).unwrap_or(default).clamp(0.1, 600.0))
        };
        match cmd {
            "help" => Reply::ok(HELP),
            "stop" | "quit" | "kill" => Reply { ok: true, text: "session ended".into(), ended: true },
            "wait" => {
                if self.state == State::Stopped {
                    return self.where_am_i();
                }
                self.wait(seconds(10.0))
            }
            "interrupt" => {
                if self.state != State::Running {
                    return Reply::err("the program is not running");
                }
                if self.remote {
                    return Reply::err("the emulator's gdbstub cannot interrupt a running program; set a breakpoint first, or `stop`");
                }
                self.gdb.interrupt();
                self.wait(Duration::from_secs(5))
            }
            "continue" | "c" => self.resume("-exec-continue", seconds(10.0)),
            "next" | "n" => self.resume(&format!("-exec-next {}", number(1)), Duration::from_secs(10)),
            "step" | "s" => self.resume(&format!("-exec-step {}", number(1)), Duration::from_secs(10)),
            "finish" => self.resume("-exec-finish", Duration::from_secs(10)),
            "until" => {
                if rest.is_empty() {
                    return Reply::err("usage: until LOCATION");
                }
                self.resume(&format!("-exec-until {}", quote(&rest)), Duration::from_secs(10))
            }
            "break" | "b" | "tbreak" => {
                if rest.is_empty() {
                    return Reply::err("usage: break LOCATION [if CONDITION]");
                }
                let (location, condition) = match rest.split_once(" if ") {
                    Some((l, c)) => (l.trim(), Some(c.trim())),
                    None => (rest.trim(), None),
                };
                let mut command = String::from("-break-insert -f ");
                if cmd == "tbreak" {
                    command.push_str("-t ");
                }
                if let Some(c) = condition {
                    command.push_str(&format!("-c {} ", quote(c)));
                }
                command.push_str(&quote(location));
                match self.gdb.cmd(&command) {
                    Ok(r) => {
                        let b = r.data.get("bkpt").cloned().unwrap_or(crate::mi::Value::Tuple(Vec::new()));
                        if b.str("pending").is_some() {
                            let n = b.int("number").unwrap_or(0);
                            let _ = self.gdb.cmd(&format!("-break-delete {n}"));
                            return Reply::err(format!("`{location}` does not name a location in the program"));
                        }
                        // A function that was also inlined has one location per copy, and
                        // then the breakpoint itself carries no single file:line.
                        let place = match (b.str("func"), b.str("fullname").or(b.str("file")), b.str("line")) {
                            (Some(func), Some(file), Some(line)) => format!("{func} ({file}:{line})"),
                            _ => {
                                let copies = b.list("locations").len();
                                format!(
                                    "{}{}",
                                    b.str("original-location").unwrap_or(location),
                                    if copies > 1 { format!(" ({copies} locations, inlined copies included)") } else { String::new() }
                                )
                            }
                        };
                        Reply::ok(format!("breakpoint {} at {place}", b.str("number").unwrap_or("?")))
                    }
                    Err(e) => Reply::err(e.to_string()),
                }
            }
            "watch" => {
                if let Some(r) = self.need_stopped() {
                    return r;
                }
                match self.gdb.cmd(&format!("-break-watch {}", quote(&rest))) {
                    Ok(r) => Reply::ok(format!(
                        "watchpoint {} on {}",
                        r.data.get("wpt").and_then(|w| w.str("number")).unwrap_or("?"),
                        rest
                    )),
                    Err(e) => Reply::err(e.to_string()),
                }
            }
            "delete" => match self.gdb.cmd(&format!("-break-delete {rest}")) {
                Ok(_) => Reply::ok(format!("deleted {rest}")),
                Err(e) => Reply::err(e.to_string()),
            },
            "breaks" => match self.gdb.cmd("-break-list") {
                Ok(r) => {
                    let body = r.data.get("BreakpointTable").map(|t| t.list("body").to_vec()).unwrap_or_default();
                    if body.is_empty() {
                        return Reply::ok("no breakpoints");
                    }
                    let lines: Vec<String> = body
                        .iter()
                        .take(40)
                        .map(|b| {
                            let place = match (b.str("fullname").or(b.str("file")), b.str("line")) {
                                (Some(f), Some(l)) => format!("{}:{l} ({})", f, b.str("func").unwrap_or("?")),
                                _ => b.str("what").or(b.str("original-location")).unwrap_or("?").to_string(),
                            };
                            format!(
                                "{:>3}  {:<11} hits {:<5} {}{}",
                                b.str("number").unwrap_or("?"),
                                b.str("type").unwrap_or("?"),
                                b.str("times").unwrap_or("0"),
                                place,
                                b.str("cond").map(|c| format!("  if {c}")).unwrap_or_default()
                            )
                        })
                        .collect();
                    Reply::ok(lines.join("\n"))
                }
                Err(e) => Reply::err(e.to_string()),
            },
            "where" | "info" | "status" => self.where_am_i(),
            "bt" | "backtrace" => {
                if let Some(r) = self.need_stopped() {
                    return r;
                }
                let limit = number(20).clamp(1, 200) as usize;
                let frames = self.gdb.backtrace(limit + 1);
                let mut lines: Vec<String> = frames.iter().take(limit).map(|f| format!("#{:<2} {}", f.level, frame_text(f))).collect();
                if frames.len() > limit {
                    lines.push(format!("… more frames (`bt {}`)", limit * 2));
                }
                Reply::ok(lines.join("\n"))
            }
            "frame" | "up" | "down" => {
                if let Some(r) = self.need_stopped() {
                    return r;
                }
                let target = match cmd {
                    "up" => self.frame + 1,
                    "down" => (self.frame - 1).max(0),
                    _ => number(0) as i64,
                };
                match self.gdb.cmd(&format!("-stack-select-frame {target}")) {
                    Ok(_) => {
                        self.frame = target;
                        self.where_am_i()
                    }
                    Err(e) => Reply::err(e.to_string()),
                }
            }
            "locals" => {
                if let Some(r) = self.need_stopped() {
                    return r;
                }
                let vars = self.gdb.frame_variables(self.frame);
                if vars.is_empty() {
                    return Reply::ok("no locals in this frame (or no debug info)");
                }
                let mut lines: Vec<String> = vars.iter().take(60).map(|(n, v)| format!("{n} = {v}")).collect();
                if vars.len() > 60 {
                    lines.push(format!("… {} more", vars.len() - 60));
                }
                Reply::ok(lines.join("\n"))
            }
            "print" | "p" => {
                if let Some(r) = self.need_stopped() {
                    return r;
                }
                if rest.is_empty() {
                    return Reply::err("usage: print EXPRESSION");
                }
                let _ = self.gdb.cmd(&format!("-stack-select-frame {}", self.frame));
                let value = self.gdb.eval(&rest);
                if value.starts_with("<error:") {
                    Reply::err(value)
                } else {
                    Reply::ok(format!("{rest} = {value}"))
                }
            }
            "x" => {
                if let Some(r) = self.need_stopped() {
                    return r;
                }
                let Some(addr_expr) = words.get(1) else { return Reply::err("usage: x ADDRESS-EXPRESSION [BYTES]") };
                let count = words.get(2).and_then(|w| w.parse::<u64>().ok()).unwrap_or(64).clamp(1, 1024);
                match self.gdb.cmd(&format!("-data-read-memory-bytes {} {count}", quote(addr_expr))) {
                    Ok(r) => {
                        let mut lines = Vec::new();
                        for block in r.data.list("memory") {
                            let begin = block.addr("begin").unwrap_or(0);
                            let bytes = block.str("contents").unwrap_or("");
                            for (row, chunk) in bytes.as_bytes().chunks(32).enumerate() {
                                let hex: Vec<&str> = chunk.chunks(2).filter_map(|p| std::str::from_utf8(p).ok()).collect();
                                let ascii: String = hex
                                    .iter()
                                    .map(|h| u8::from_str_radix(h, 16).unwrap_or(0))
                                    .map(|b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                                    .collect();
                                lines.push(format!("{:#x}:  {:<47}  {ascii}", begin + row as u64 * 16, hex.join(" ")));
                            }
                        }
                        Reply::ok(lines.join("\n"))
                    }
                    Err(e) => Reply::err(e.to_string()),
                }
            }
            "threads" => match self.gdb.cmd("-thread-info") {
                Ok(r) => {
                    let current = r.data.str("current-thread-id").unwrap_or("").to_string();
                    let lines: Vec<String> = r
                        .data
                        .list("threads")
                        .iter()
                        .take(64)
                        .map(|t| {
                            let id = t.str("id").unwrap_or("?");
                            let frame = t.get("frame").map(Frame::from_mi).unwrap_or_default();
                            format!("{}{id:>3}  {}  {}", if id == current { "*" } else { " " }, t.str("state").unwrap_or("?"), frame_text(&frame))
                        })
                        .collect();
                    Reply::ok(lines.join("\n"))
                }
                Err(e) => Reply::err(e.to_string()),
            },
            "gdb" => {
                if rest.is_empty() {
                    return Reply::err("usage: gdb COMMAND");
                }
                match self.gdb.console(&rest) {
                    Ok(text) => Reply::ok(clip(text.trim_end(), 3000)),
                    Err(e) => Reply::err(e.to_string()),
                }
            }
            other => Reply::err(format!("unknown session command `{other}`\n{HELP}")),
        }
    }

    fn where_am_i(&mut self) -> Reply {
        if let Some(r) = self.need_stopped() {
            return r;
        }
        let frames = self.gdb.backtrace((self.frame + 1) as usize);
        let Some(frame) = frames.into_iter().find(|f| f.level == self.frame) else {
            return Reply::err("no stack");
        };
        let mut text = format!("frame {}: {}", self.frame, frame_text(&frame));
        if let Some(src) = source_line(&frame) {
            text.push('\n');
            text.push_str(&src);
        }
        let locals = self.locals_line(8);
        if !locals.is_empty() {
            text.push('\n');
            text.push_str(&locals);
        }
        Reply::ok(text)
    }

    fn shutdown(self) {
        self.gdb.shutdown();
    }
}

/// Run the session daemon: start the program, then answer requests on `socket` until the
/// session ends or nobody has used it for `idle`.
pub fn serve(req: &RunRequest, socket: &Path, idle: Duration) -> Result<()> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    listener.set_nonblocking(true)?;
    let (mut session, first) = match Session::launch(req) {
        Ok(ok) => ok,
        Err(e) => {
            // Tell the waiting client why there is no session.
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = stream.set_nonblocking(false);
                    let reply = Reply { ok: false, text: format!("{e:#}"), ended: true };
                    let _ = writeln!(stream, "{}", reply.to_json());
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = std::fs::remove_file(socket);
            return Err(e);
        }
    };
    let mut greeting = Some(first);
    let mut ended = session.state == State::Exited;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut reader = BufReader::new(stream.try_clone()?);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let words: Vec<String> = serde_json::from_str(line.trim()).unwrap_or_default();
                let mut reply = if words.first().map(|w| w.as_str()) == Some("__hello") {
                    session.last_activity = Instant::now();
                    Reply { ok: true, text: greeting.take().unwrap_or_default(), ended }
                } else if ended {
                    Reply { ok: false, text: "the program has exited; the session is over".into(), ended: true }
                } else {
                    session.handle(&words)
                };
                if reply.ended {
                    ended = true;
                }
                reply.ended = ended;
                let mut stream = stream;
                let _ = writeln!(stream, "{}", reply.to_json());
                if ended && greeting.is_none() {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if session.last_activity.elapsed() > idle {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => bail!("session socket failed: {e}"),
        }
    }
    session.shutdown();
    let _ = std::fs::remove_file(socket);
    Ok(())
}

/// Send one command to a session and wait for its reply.
pub fn request(socket: &Path, words: &[String], timeout: Duration) -> Result<Reply> {
    let gone = || anyhow!("the session has ended (start a new one with `abyss dbg start -- <program>`)");
    let mut stream = UnixStream::connect(socket).map_err(|_| gone())?;
    stream.set_read_timeout(Some(timeout))?;
    writeln!(stream, "{}", serde_json::to_string(words)?).map_err(|_| gone())?;
    let mut line = String::new();
    match BufReader::new(stream).read_line(&mut line) {
        Ok(_) if !line.trim().is_empty() => {}
        Ok(_) => return Err(gone()),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
            bail!("the session did not answer within {:?}", timeout)
        }
        Err(_) => return Err(gone()),
    }
    Reply::from_json(line.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_round_trip() {
        let r = Reply { ok: true, text: "step: f at a.c:3\n    3  x++;".into(), ended: false };
        assert_eq!(Reply::from_json(&r.to_json()).unwrap(), r);
        assert!(Reply::from_json("nonsense").is_err());
    }
}
