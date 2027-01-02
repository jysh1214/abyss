//! `abyss dbg`: a debug session driven one command at a time.
//!
//! `abyss dbg start -- <program>` leaves a small daemon behind that owns GDB; every later
//! `abyss dbg <command>` is one request to it. That suits a caller whose every action is a
//! separate process, which an interactive debugger prompt does not.

use crate::run::{launcher_for, resolve_program, scratch_dir, symbolizer};
use crate::toolchain::fnv_hex;
use abyss_db::project::Project;
use abyss_gdb::run::RunRequest;
use abyss_gdb::session;
use anyhow::{anyhow, bail, Context, Result};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Sockets live in the runtime directory, not under the project: a Unix socket path is
/// limited to about 100 bytes and project paths can be long.
fn socket_dir() -> PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()) {
        Some(dir) => PathBuf::from(dir),
        None => std::env::temp_dir(),
    }
}

fn socket_prefix(project: &Project) -> String {
    format!("abyss-{}-", &fnv_hex(project.root.to_string_lossy().as_bytes())[..8])
}

fn socket_path(project: &Project, id: &str) -> PathBuf {
    socket_dir().join(format!("{}{id}.sock", socket_prefix(project)))
}

/// Ids of sessions whose daemon still answers.
fn live_sessions(project: &Project) -> Vec<String> {
    let prefix = socket_prefix(project);
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(socket_dir()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(id) = name.strip_prefix(&prefix).and_then(|n| n.strip_suffix(".sock")) else { continue };
            if std::os::unix::net::UnixStream::connect(entry.path()).is_ok() {
                out.push(id.to_string());
            } else {
                let _ = std::fs::remove_file(entry.path()); // daemon is gone
            }
        }
    }
    out.sort();
    out
}

fn current_marker(project: &Project) -> PathBuf {
    project.sessions_dir().join("current")
}

fn pick_session(project: &Project, explicit: Option<&str>) -> Result<String> {
    let live = live_sessions(project);
    if let Some(id) = explicit {
        if !live.iter().any(|s| s == id) {
            bail!("no live session `{id}` (live: {})", if live.is_empty() { "none".into() } else { live.join(", ") });
        }
        return Ok(id.to_string());
    }
    let current = std::fs::read_to_string(current_marker(project)).unwrap_or_default().trim().to_string();
    if live.iter().any(|s| *s == current) {
        return Ok(current);
    }
    match live.as_slice() {
        [] => bail!("no debug session is running; start one with `abyss dbg start -- <program> [args]`"),
        [only] => Ok(only.clone()),
        many => bail!("several sessions are live ({}); choose one with -s", many.join(", ")),
    }
}

pub struct DbgArgs {
    pub revision: Option<String>,
    pub variant: Option<String>,
    pub session: Option<String>,
    pub words: Vec<String>,
}

pub fn cmd_dbg(project: &Project, json: bool, args: &DbgArgs) -> Result<i32> {
    let words = &args.words;
    match words.first().map(|s| s.as_str()) {
        None | Some("help") => {
            println!("abyss dbg start [-V VARIANT] [-s NAME] -- <program> [args]   start a session (stops at main)\nabyss dbg list                                  live sessions\nabyss dbg [-s NAME] <command>                   one of the commands below\n\n{}", session::HELP);
            Ok(0)
        }
        Some("list") => {
            let live = live_sessions(project);
            let current = std::fs::read_to_string(current_marker(project)).unwrap_or_default().trim().to_string();
            if json {
                println!("{}", serde_json::json!({ "sessions": live, "current": current }));
            } else if live.is_empty() {
                println!("no live sessions");
            } else {
                for id in live {
                    println!("{id}{}", if id == current { "  (current)" } else { "" });
                }
            }
            Ok(0)
        }
        Some("start") => start(project, json, args),
        Some(_) => {
            let id = pick_session(project, args.session.as_deref())?;
            // `continue 120` may legitimately take two minutes to answer.
            let reply = session::request(&socket_path(project, &id), words, Duration::from_secs(660))?;
            print_reply(json, &id, &reply);
            Ok(if reply.ok { 0 } else { 1 })
        }
    }
}

fn print_reply(json: bool, id: &str, reply: &session::Reply) {
    if json {
        println!("{}", serde_json::json!({ "session": id, "ok": reply.ok, "ended": reply.ended, "text": reply.text }));
    } else if reply.ok {
        println!("{}", reply.text);
    } else {
        println!("error: {}", reply.text);
    }
}

/// Options of `dbg start` given after the word `start`, as in
/// `abyss dbg start -V asan -- app`. Returns (variant, revision, session, command).
fn split_start_words(words: &[String]) -> Result<(Option<String>, Option<String>, Option<String>, Vec<String>)> {
    let (mut variant, mut revision, mut session) = (None, None, None);
    let Some(separator) = words.iter().position(|w| w == "--") else {
        if words.first().map(|w| w.starts_with('-')).unwrap_or(false) {
            bail!("put `--` before the program: abyss dbg start [-V VARIANT] [-s NAME] -- <program> [args]");
        }
        return Ok((None, None, None, words.to_vec()));
    };
    let mut i = 0;
    while i < separator {
        let word = words[i].as_str();
        let (name, inline) = match word.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (word, None),
        };
        let slot = match name {
            "-V" | "--variant" => &mut variant,
            "--rev" => &mut revision,
            "-s" | "--session" => &mut session,
            other => bail!("`{other}` is not an option of `dbg start` (options: -V VARIANT, --rev LABEL, -s NAME)"),
        };
        *slot = match inline {
            Some(v) => Some(v),
            None => {
                i += 1;
                Some(words.get(i).filter(|_| i < separator).ok_or_else(|| anyhow!("`{name}` needs a value"))?.clone())
            }
        };
        i += 1;
    }
    Ok((variant, revision, session, words[separator + 1..].to_vec()))
}

fn start(project: &Project, json: bool, args: &DbgArgs) -> Result<i32> {
    let (variant, revision, session, command) = split_start_words(&args.words[1..])?;
    let variant = variant.or_else(|| args.variant.clone());
    let revision = revision.or_else(|| args.revision.clone());
    let session = session.or_else(|| args.session.clone());
    if command.is_empty() {
        bail!("usage: abyss dbg start [-V VARIANT] [-s NAME] -- <program> [args]");
    }
    std::fs::create_dir_all(project.sessions_dir())?;
    let live = live_sessions(project);
    let id = match &session {
        Some(name) => {
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || name.is_empty() {
                bail!("session names may contain letters, digits, - and _ only");
            }
            if live.iter().any(|s| s == name) {
                bail!("session `{name}` is already running (`abyss dbg -s {name} stop` ends it)");
            }
            name.clone()
        }
        None => (1..).map(|n| format!("s{n}")).find(|c| !live.contains(c)).unwrap(),
    };
    let exe = std::env::current_exe().context("locating the abyss executable")?;
    let log = project.sessions_dir().join(format!("{id}.log"));
    let mut daemon = Command::new(exe);
    daemon.arg("-C").arg(&project.root);
    if let Some(rev) = &revision {
        daemon.arg("--rev").arg(rev);
    }
    if let Some(variant) = &variant {
        daemon.arg("-V").arg(variant);
    }
    daemon.arg("dbg-daemon").arg(&id).arg("--").args(&command);
    daemon.stdin(Stdio::null()).stdout(std::fs::File::create(&log)?).stderr(std::fs::File::create(&log)?);
    // The daemon must outlive this process and whatever process group started it.
    unsafe {
        use std::os::unix::process::CommandExt;
        daemon.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = daemon.spawn().context("starting the session daemon")?;

    let socket = socket_path(project, &id);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if socket.exists() {
            if let Ok(reply) = session::request(&socket, &["__hello".to_string()], Duration::from_secs(60)) {
                if !reply.ok {
                    bail!("could not start the session: {}", reply.text);
                }
                std::fs::write(current_marker(project), &id)?;
                if json {
                    println!("{}", serde_json::json!({ "session": id, "ok": true, "ended": reply.ended, "text": reply.text }));
                } else {
                    println!("session {id} started\n{}", reply.text);
                    if !reply.ended {
                        println!("next: abyss dbg break <file:line> | next | step | continue | print <expr> | bt | stop");
                    }
                }
                return Ok(0);
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            let log_text = std::fs::read_to_string(&log).unwrap_or_default();
            bail!("the session daemon exited ({status}): {}", log_text.trim().lines().last().unwrap_or("no message"));
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            bail!("the session did not come up within 60 s (log: {})", log.display());
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// Body of the hidden `dbg-daemon` command.
pub fn cmd_daemon(project: &Project, revision: Option<&str>, variant: Option<&str>, id: &str, command: &[String]) -> Result<()> {
    if command.is_empty() {
        bail!("no program given");
    }
    let (request, socket) = {
        let db = project.open_db()?;
        let resolved = resolve_program(project, &db, revision, variant, &command[0])?;
        let request = RunRequest {
            gdb: project.config().gdb.unwrap_or_else(|| "gdb".into()),
            program: resolved.program.clone(),
            args: command[1..].to_vec(),
            cwd: std::env::current_dir()?,
            env: Vec::new(),
            probes: Vec::new(),
            max_hits: 0,
            timeout: Duration::from_secs(3600),
            launcher: launcher_for(project, &resolved.scope)?,
            scratch: scratch_dir(project, &format!("session-{id}")),
            symbolizer: symbolizer(project),
            stdin: None,
            serve: None,
            leaks: false,
        };
        (request, socket_path(project, id))
    };
    session::serve(&request, &socket, Duration::from_secs(1800)).map_err(|e| anyhow!("{e:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(words: &[&str]) -> Vec<String> {
        words.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn start_takes_its_options_before_the_separator() {
        let (v, r, s, cmd) = split_start_words(&w(&["-V", "asan", "-s", "one", "--", "app", "-V", "x"])).unwrap();
        assert_eq!((v.as_deref(), r, s.as_deref()), (Some("asan"), None, Some("one")));
        assert_eq!(cmd, ["app", "-V", "x"], "what follows -- belongs to the program");
        let (v, r, _, cmd) = split_start_words(&w(&["--variant=tsan", "--rev", "abc", "--", "app"])).unwrap();
        assert_eq!((v.as_deref(), r.as_deref(), cmd.len()), (Some("tsan"), Some("abc"), 1));
        // Without a separator everything is the program and its arguments.
        let (v, _, _, cmd) = split_start_words(&w(&["app", "--flag"])).unwrap();
        assert_eq!((v, cmd), (None, w(&["app", "--flag"])));
        assert!(split_start_words(&w(&["-V", "asan", "app"])).is_err(), "options need the separator");
        assert!(split_start_words(&w(&["--bogus", "--", "app"])).is_err());
        assert!(split_start_words(&w(&["-V", "--", "app"])).is_err(), "a value is required");
    }
}
