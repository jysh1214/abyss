//! GDB/MI: the machine interface abyss drives GDB through.
//!
//! One `Gdb` owns one gdb process. Commands are synchronous: `cmd` sends a command with a
//! token and waits for its result record; everything asynchronous that arrives meanwhile
//! (stops, thread and library notifications, console text) is kept for the caller.

use anyhow::{anyhow, bail, Context, Result};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// A value in MI output.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    /// `{name=value,...}`; also used for the top-level result list of a record.
    Tuple(Vec<(String, Value)>),
    /// `[value,...]` or `[name=value,...]`; names of named entries are dropped.
    List(Vec<Value>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Tuple(items) => items.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn list(&self, key: &str) -> &[Value] {
        match self.get(key) {
            Some(Value::List(items)) => items,
            _ => &[],
        }
    }

    pub fn int(&self, key: &str) -> Option<i64> {
        self.str(key).and_then(|s| s.parse().ok())
    }

    /// Hex (`0x...`) or decimal number.
    pub fn addr(&self, key: &str) -> Option<u64> {
        let s = self.str(key)?;
        match s.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => s.parse().ok(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `^done`, `^running`, `^error` ...
    Result,
    /// `*stopped`, `*running`
    Exec,
    /// `=thread-created`, `=library-loaded` ...
    Notify,
    /// `+download` and other progress
    Status,
    /// `~"text"`: what the CLI would have printed
    Console,
    /// `@"text"`: output of the program (remote targets only)
    Target,
    /// `&"text"`: gdb's own log
    Log,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub kind: Kind,
    pub token: Option<u64>,
    /// `done`, `stopped`, `thread-group-started` ...; empty for stream records.
    pub class: String,
    /// Named results of the record; for stream records a one-entry tuple `text`.
    pub data: Value,
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn cstring(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        while let Some(c) = self.peek() {
            self.i += 1;
            match c {
                b'"' => return Some(String::from_utf8_lossy(&out).into_owned()),
                b'\\' => {
                    let e = self.peek()?;
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'e' => out.push(0x1b),
                        b'0'..=b'7' => {
                            // up to three octal digits
                            let mut v = (e - b'0') as u32;
                            for _ in 0..2 {
                                match self.peek() {
                                    Some(d @ b'0'..=b'7') => {
                                        v = v * 8 + (d - b'0') as u32;
                                        self.i += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push(v as u8);
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
        None
    }

    fn value(&mut self, depth: u32) -> Option<Value> {
        if depth > 64 {
            return None;
        }
        match self.peek()? {
            b'"' => self.cstring().map(Value::Str),
            b'{' => {
                self.i += 1;
                let items = self.results(b'}', depth + 1)?;
                Some(Value::Tuple(items))
            }
            b'[' => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    match self.peek()? {
                        b']' => {
                            self.i += 1;
                            return Some(Value::List(items));
                        }
                        b',' => self.i += 1,
                        b'"' | b'{' | b'[' => items.push(self.value(depth + 1)?),
                        _ => {
                            // name=value inside a list
                            self.name()?;
                            items.push(self.value(depth + 1)?);
                        }
                    }
                }
            }
            _ => None,
        }
    }

    fn name(&mut self) -> Option<String> {
        let start = self.i;
        while let Some(c) = self.peek() {
            if c == b'=' {
                let name = String::from_utf8_lossy(&self.s[start..self.i]).into_owned();
                self.i += 1;
                return Some(name);
            }
            if c == b',' || c == b'}' || c == b']' {
                return None;
            }
            self.i += 1;
        }
        None
    }

    /// `name=value,name=value` up to `end` (or end of input when `end` is 0).
    fn results(&mut self, end: u8, depth: u32) -> Option<Vec<(String, Value)>> {
        let mut items = Vec::new();
        loop {
            match self.peek() {
                None => return if end == 0 { Some(items) } else { None },
                Some(c) if c == end => {
                    self.i += 1;
                    return Some(items);
                }
                Some(b',') => self.i += 1,
                Some(_) => {
                    let name = self.name()?;
                    let value = self.value(depth)?;
                    items.push((name, value));
                }
            }
        }
    }
}

/// Parse one line of MI output. `(gdb)` prompts and unparseable lines give `None`.
pub fn parse_line(line: &str) -> Option<Record> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.is_empty() || line.starts_with("(gdb)") {
        return None;
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let token = if i > 0 { line[..i].parse().ok() } else { None };
    let marker = *bytes.get(i)?;
    let rest = &line[i + 1..];
    let stream = |kind: Kind| -> Option<Record> {
        let mut p = Parser { s: rest.as_bytes(), i: 0 };
        let text = p.cstring()?;
        Some(Record { kind, token, class: String::new(), data: Value::Tuple(vec![("text".into(), Value::Str(text))]) })
    };
    let kind = match marker {
        b'^' => Kind::Result,
        b'*' => Kind::Exec,
        b'=' => Kind::Notify,
        b'+' => Kind::Status,
        b'~' => return stream(Kind::Console),
        b'@' => return stream(Kind::Target),
        b'&' => return stream(Kind::Log),
        _ => return None,
    };
    let (class, results) = match rest.split_once(',') {
        Some((c, r)) => (c, r),
        None => (rest, ""),
    };
    let mut p = Parser { s: results.as_bytes(), i: 0 };
    let data = Value::Tuple(p.results(0, 0).unwrap_or_default());
    Some(Record { kind, token, class: class.to_string(), data })
}

/// Quote a string as an MI c-string argument.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Frame {
    pub level: i64,
    pub addr: Option<u64>,
    pub func: Option<String>,
    /// Full path when gdb knows it, else the name as recorded in the debug info.
    pub file: Option<String>,
    pub line: Option<i64>,
    /// Object file the frame is in, for frames without debug info.
    pub module: Option<String>,
}

impl Frame {
    pub fn from_mi(v: &Value) -> Frame {
        Frame {
            level: v.int("level").unwrap_or(0),
            addr: v.addr("addr"),
            func: v.str("func").filter(|f| *f != "??").map(|s| s.to_string()),
            file: v.str("fullname").or_else(|| v.str("file")).map(|s| s.to_string()),
            line: v.int("line"),
            module: v.str("from").map(|s| s.to_string()),
        }
    }

    pub fn location(&self) -> String {
        match (&self.file, self.line) {
            (Some(f), Some(l)) => format!("{f}:{l}"),
            _ => self.module.clone().unwrap_or_else(|| format!("{:#x}", self.addr.unwrap_or(0))),
        }
    }
}

/// Why the program stopped.
#[derive(Debug, Clone, PartialEq)]
pub struct Stop {
    /// `breakpoint-hit`, `signal-received`, `exited`, `exited-normally`,
    /// `exited-signalled`, `end-stepping-range`, `function-finished`, `watchpoint-trigger`.
    /// Empty when gdb gave none (e.g. after an interrupt on some targets).
    /// `exited-unreported` is ours: the program is gone but gdb never said how, which
    /// happens when an emulator dies with the program instead of reporting its end.
    pub reason: String,
    pub signal: Option<String>,
    pub exit_code: Option<i32>,
    pub breakpoint: Option<i64>,
    pub thread: Option<i64>,
    pub frame: Option<Frame>,
    pub raw: Value,
}

impl Stop {
    fn from_record(r: &Record) -> Stop {
        let d = &r.data;
        Stop {
            reason: d.str("reason").unwrap_or("").to_string(),
            signal: d.str("signal-name").map(|s| s.to_string()),
            // gdb prints the exit code in octal
            exit_code: d.str("exit-code").and_then(|s| i32::from_str_radix(s, 8).ok()),
            breakpoint: d.int("bkptno"),
            thread: d.int("thread-id"),
            frame: d.get("frame").map(Frame::from_mi),
            raw: d.clone(),
        }
    }

    pub fn exited(&self) -> bool {
        self.reason.starts_with("exited")
    }
}

pub struct Gdb {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<String>,
    next_token: u64,
    /// Async and stream records not yet consumed.
    pending: VecDeque<Record>,
    /// Process id of the debuggee, once gdb has started it (native targets).
    pub inferior_pid: Option<i32>,
    /// Process to signal instead, when the debuggee is not a child of gdb: the emulator
    /// whose gdbstub gdb is connected to.
    pub stub_pid: Option<i32>,
    /// Console and log text of the most recent command.
    pub last_console: String,
    /// When gdb announced that the program's process is gone, and the exit code it gave.
    /// A stop record normally follows at once; see `wait_stop` for when none does.
    group_exited: Option<(Instant, Option<i32>)>,
}

impl Gdb {
    /// Start `gdb` in MI mode without reading any init files.
    pub fn spawn(gdb: &str) -> Result<Gdb> {
        let mut child = Command::new(gdb)
            .args(["-q", "-nx", "--interpreter=mi3"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("starting `{gdb}`"))?;
        let stdin = child.stdin.take().ok_or_else(|| anyhow!("gdb has no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("gdb has no stdout"))?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        let mut gdb = Gdb { child, stdin, rx, next_token: 1, pending: VecDeque::new(), inferior_pid: None, stub_pid: None, last_console: String::new(), group_exited: None };
        for setup in [
            "-gdb-set confirm off",
            "-gdb-set pagination off",
            "-gdb-set width 0",
            "-gdb-set debuginfod enabled off",
            "-gdb-set print elements 64",
            "-gdb-set print repeats 8",
            "-gdb-set breakpoint pending on",
        ] {
            gdb.cmd(setup)?;
        }
        Ok(gdb)
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    fn note(&mut self, record: &Record) {
        if record.kind == Kind::Notify && record.class == "thread-group-started" {
            self.inferior_pid = record.data.str("pid").and_then(|p| p.parse().ok());
            self.group_exited = None;
        }
        if record.kind == Kind::Notify && record.class == "thread-group-exited" {
            // gdb prints the exit code in octal
            let code = record.data.str("exit-code").and_then(|s| i32::from_str_radix(s, 8).ok());
            self.group_exited = Some((Instant::now(), code));
        }
    }

    fn read(&mut self, deadline: Instant) -> Result<Option<Record>> {
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            match self.rx.recv_timeout(deadline - now) {
                Ok(line) => {
                    if let Some(record) = parse_line(&line) {
                        self.note(&record);
                        return Ok(Some(record));
                    }
                }
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(RecvTimeoutError::Disconnected) => bail!("gdb exited unexpectedly"),
            }
        }
    }

    /// Send an MI command and wait (up to `timeout`) for its result record. An `^error`
    /// result becomes an `Err` carrying gdb's message.
    pub fn cmd_timeout(&mut self, command: &str, timeout: Duration) -> Result<Record> {
        let token = self.next_token;
        self.next_token += 1;
        self.last_console.clear();
        writeln!(self.stdin, "{token}{command}").context("writing to gdb")?;
        self.stdin.flush().ok();
        let deadline = Instant::now() + timeout;
        loop {
            let Some(record) = self.read(deadline)? else {
                bail!("gdb did not answer `{command}` within {:?}", timeout);
            };
            match record.kind {
                Kind::Result if record.token == Some(token) => {
                    if record.class == "error" {
                        bail!("{}", record.data.str("msg").unwrap_or("gdb reported an error").trim());
                    }
                    return Ok(record);
                }
                Kind::Result => {} // answer to a command we gave up on
                Kind::Console | Kind::Log => {
                    if let Some(t) = record.data.str("text") {
                        self.last_console.push_str(t);
                    }
                }
                _ => self.pending.push_back(record),
            }
        }
    }

    pub fn cmd(&mut self, command: &str) -> Result<Record> {
        self.cmd_timeout(command, Duration::from_secs(30))
    }

    /// Run a CLI command and return what it printed.
    pub fn console(&mut self, command: &str) -> Result<String> {
        self.cmd(&format!("-interpreter-exec console {}", quote(command)))?;
        Ok(self.last_console.clone())
    }

    /// Wait for the program to stop. `Ok(None)` means it is still running at the deadline.
    pub fn wait_stop(&mut self, timeout: Duration) -> Result<Option<Stop>> {
        // How long a stop record may lag behind the news that the process is gone.
        const UNREPORTED_AFTER: Duration = Duration::from_millis(300);
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(pos) = self.pending.iter().position(|r| r.kind == Kind::Exec && r.class == "stopped") {
                let record = self.pending.remove(pos).unwrap();
                // Anything queued before the stop is stale now.
                self.pending.retain(|r| !(r.kind == Kind::Exec));
                self.group_exited = None;
                return Ok(Some(Stop::from_record(&record)));
            }
            // The process is gone and gdb has had time to say why: it will not.
            let read_until = match self.group_exited {
                Some((at, exit_code)) if at.elapsed() >= UNREPORTED_AFTER => {
                    self.group_exited = None;
                    self.pending.retain(|r| !(r.kind == Kind::Exec));
                    return Ok(Some(Stop {
                        reason: "exited-unreported".to_string(),
                        signal: None,
                        exit_code,
                        breakpoint: None,
                        thread: None,
                        frame: None,
                        raw: Value::Tuple(Vec::new()),
                    }));
                }
                Some((at, _)) => deadline.min(at + UNREPORTED_AFTER),
                None => deadline,
            };
            match self.read(read_until)? {
                Some(record) => self.pending.push_back(record),
                None if read_until < deadline => continue,
                None => return Ok(None),
            }
            if self.pending.len() > 50_000 {
                // Library and thread notifications of a long run; keep only what matters.
                self.pending.retain(|r| r.kind == Kind::Exec);
            }
        }
    }

    /// Text the program wrote through a remote target's console since the last call.
    pub fn take_target_output(&mut self) -> String {
        let mut out = String::new();
        self.pending.retain(|r| {
            if r.kind == Kind::Target {
                if let Some(t) = r.data.str("text") {
                    out.push_str(t);
                }
                false
            } else {
                true
            }
        });
        out
    }

    /// Stop a running program by sending it SIGINT; gdb reports the signal as a stop.
    /// gdb itself is not reading commands while the program runs, so the signal goes to
    /// the program (or to the emulator running it, which hands it to its gdbstub).
    pub fn interrupt(&mut self) {
        if let Some(pid) = self.stub_pid.or(self.inferior_pid) {
            unsafe {
                libc::kill(pid, libc::SIGINT);
            }
        }
    }

    pub fn backtrace(&mut self, max_frames: usize) -> Vec<Frame> {
        let Ok(record) = self.cmd(&format!("-stack-list-frames 0 {}", max_frames.saturating_sub(1))) else {
            return Vec::new();
        };
        record.data.list("stack").iter().map(Frame::from_mi).collect()
    }

    /// `name = value` for the locals and arguments of one frame; aggregates are shown by
    /// type only.
    pub fn frame_variables(&mut self, frame: i64) -> Vec<(String, String)> {
        let thread = self.cmd("-thread-info").ok().and_then(|r| r.data.int("current-thread-id")).unwrap_or(1);
        let Ok(record) = self.cmd(&format!("-stack-list-variables --thread {thread} --frame {frame} --simple-values")) else {
            return Vec::new();
        };
        record
            .data
            .list("variables")
            .iter()
            .filter_map(|v| {
                let name = v.str("name")?.to_string();
                let value = match v.str("value") {
                    Some(val) => clip(val, 160),
                    None => format!("<{}>", v.str("type").unwrap_or("aggregate")),
                };
                Some((name, value))
            })
            .collect()
    }

    /// Evaluate an expression in the selected frame; errors come back as `<error: ...>`.
    pub fn eval(&mut self, expr: &str) -> String {
        match self.cmd(&format!("-data-evaluate-expression {}", quote(expr))) {
            Ok(r) => clip(r.data.str("value").unwrap_or(""), 400),
            Err(e) => format!("<error: {e}>"),
        }
    }

    pub fn shutdown(mut self) {
        let _ = writeln!(self.stdin, "-gdb-exit");
        let _ = self.stdin.flush();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max).collect();
        format!("{head}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stop_record() {
        let line = r#"*stopped,reason="breakpoint-hit",disp="keep",bkptno="2",frame={addr="0x0000555555555189",func="vec_dot",args=[{name="a",value="0x7ffe"}],file="vec.c",fullname="/src/vec.c",line="34",arch="i386:x86-64"},thread-id="1",stopped-threads="all",core="3""#;
        let r = parse_line(line).unwrap();
        assert_eq!((r.kind, r.class.as_str()), (Kind::Exec, "stopped"));
        let stop = Stop::from_record(&r);
        assert_eq!(stop.reason, "breakpoint-hit");
        assert_eq!(stop.breakpoint, Some(2));
        let f = stop.frame.unwrap();
        assert_eq!(f.func.as_deref(), Some("vec_dot"));
        assert_eq!(f.file.as_deref(), Some("/src/vec.c"));
        assert_eq!(f.line, Some(34));
        assert_eq!(f.addr, Some(0x555555555189));
    }

    #[test]
    fn parses_results_tokens_streams_and_escapes() {
        let r = parse_line(r#"12^done,value="{x = 1, s = 0x4 \"a\\tb\"}""#).unwrap();
        assert_eq!(r.token, Some(12));
        // gdb escapes the backslash of the inner string, so it survives as two characters.
        assert_eq!(r.data.str("value"), Some("{x = 1, s = 0x4 \"a\\tb\"}"));
        let r = parse_line(r#"~"line one\n""#).unwrap();
        assert_eq!((r.kind, r.data.str("text")), (Kind::Console, Some("line one\n")));
        let r = parse_line(r#"^error,msg="No symbol \"zz\" in current context.""#).unwrap();
        assert_eq!(r.class, "error");
        assert!(parse_line("(gdb) ").is_none());
        let r = parse_line(r#"*stopped,reason="exited",exit-code="02""#).unwrap();
        assert_eq!(Stop::from_record(&r).exit_code, Some(2));
        assert!(Stop::from_record(&r).exited());
    }

    #[test]
    fn parses_nested_lists() {
        let r = parse_line(r#"^done,stack=[frame={level="0",addr="0x1",func="f"},frame={level="1",addr="0x2",func="??",from="/lib/libc.so.6"}],empty=[],t={}"#).unwrap();
        let frames: Vec<Frame> = r.data.list("stack").iter().map(Frame::from_mi).collect();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1].func, None);
        assert_eq!(frames[1].module.as_deref(), Some("/lib/libc.so.6"));
        assert!(r.data.list("empty").is_empty());
    }

    #[test]
    fn quotes_arguments() {
        assert_eq!(quote(r#"a "b" \c"#), r#""a \"b\" \\c""#);
    }
}
