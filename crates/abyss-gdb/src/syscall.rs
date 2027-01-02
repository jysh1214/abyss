//! System calls as a kind of probe: what the program asked of the kernel, with what
//! arguments, and what it got back.
//!
//! GDB stops the program where it enters a system call and where it returns from one
//! (`catch syscall`), and says which call it is. The arguments and the result are in
//! registers; this module knows which, how to show them, and the names of the errors.
//!
//! A program in an emulator is another matter. There the result is not in its register
//! yet when GDB is told of the return, and stepping on to where it is does not work
//! with several threads. The emulator keeps a log of its own (`qemu -strace`), which
//! [`EmulatorLog`] reads instead: the program is not stopped at all.

/// How one argument of a system call is shown.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Arg {
    /// An `int`: a descriptor, a process id, a signal. Its 32 bits are what counts; the
    /// rest of the register is whatever the caller left there.
    Int,
    /// A size, a count of bytes, an offset: the whole register.
    Long,
    /// A descriptor of a directory, or the one that stands for the current directory.
    Dir,
    /// Flags, a mode, a protection: 32 bits of them.
    Flags,
    /// Bits that fill the register, or a value that may be an address.
    Hex,
    /// An address.
    Ptr,
    /// The address of a string, shown as the string.
    Str,
}

use Arg::{Dir, Flags, Hex, Int, Long, Ptr, Str};

/// What the arguments of the common system calls are. A call that is not listed is shown
/// with all six argument registers, whatever it takes.
const SIGNATURES: &[(&str, &[Arg])] = &[
    // files and descriptors
    ("read", &[Int, Ptr, Long]),
    ("write", &[Int, Ptr, Long]),
    ("pread64", &[Int, Ptr, Long, Long]),
    ("pwrite64", &[Int, Ptr, Long, Long]),
    ("readv", &[Int, Ptr, Int]),
    ("writev", &[Int, Ptr, Int]),
    ("open", &[Str, Flags, Flags]),
    ("openat", &[Dir, Str, Flags, Flags]),
    ("openat2", &[Dir, Str, Ptr, Long]),
    ("creat", &[Str, Flags]),
    ("close", &[Int]),
    ("close_range", &[Int, Int, Flags]),
    ("stat", &[Str, Ptr]),
    ("lstat", &[Str, Ptr]),
    ("fstat", &[Int, Ptr]),
    ("newfstatat", &[Dir, Str, Ptr, Flags]),
    ("statx", &[Dir, Str, Flags, Flags, Ptr]),
    ("access", &[Str, Int]),
    ("faccessat", &[Dir, Str, Int]),
    ("faccessat2", &[Dir, Str, Int, Flags]),
    ("lseek", &[Int, Long, Int]),
    ("unlink", &[Str]),
    ("unlinkat", &[Dir, Str, Flags]),
    ("rename", &[Str, Str]),
    ("renameat", &[Dir, Str, Dir, Str]),
    ("renameat2", &[Dir, Str, Dir, Str, Flags]),
    ("mkdir", &[Str, Flags]),
    ("mkdirat", &[Dir, Str, Flags]),
    ("rmdir", &[Str]),
    ("chdir", &[Str]),
    ("fchdir", &[Int]),
    ("getcwd", &[Ptr, Long]),
    ("readlink", &[Str, Ptr, Long]),
    ("readlinkat", &[Dir, Str, Ptr, Long]),
    ("chmod", &[Str, Flags]),
    ("fchmod", &[Int, Flags]),
    ("fchmodat", &[Dir, Str, Flags]),
    ("chown", &[Str, Int, Int]),
    ("fchown", &[Int, Int, Int]),
    ("fchownat", &[Dir, Str, Int, Int, Flags]),
    ("truncate", &[Str, Long]),
    ("ftruncate", &[Int, Long]),
    ("fsync", &[Int]),
    ("fdatasync", &[Int]),
    ("getdents", &[Int, Ptr, Long]),
    ("getdents64", &[Int, Ptr, Long]),
    ("dup", &[Int]),
    ("dup2", &[Int, Int]),
    ("dup3", &[Int, Int, Flags]),
    ("fcntl", &[Int, Int, Hex]),
    ("ioctl", &[Int, Flags, Hex]),
    ("flock", &[Int, Int]),
    ("pipe", &[Ptr]),
    ("pipe2", &[Ptr, Flags]),
    ("link", &[Str, Str]),
    ("linkat", &[Dir, Str, Dir, Str, Flags]),
    ("symlink", &[Str, Str]),
    ("symlinkat", &[Str, Dir, Str]),
    ("utimensat", &[Dir, Str, Ptr, Flags]),
    ("statfs", &[Str, Ptr]),
    ("fstatfs", &[Int, Ptr]),
    ("mount", &[Str, Str, Str, Hex, Ptr]),
    ("umount2", &[Str, Flags]),
    ("chroot", &[Str]),
    ("sendfile", &[Int, Int, Ptr, Long]),
    // memory
    ("mmap", &[Ptr, Long, Flags, Flags, Int, Long]),
    ("munmap", &[Ptr, Long]),
    ("mprotect", &[Ptr, Long, Flags]),
    ("mremap", &[Ptr, Long, Long, Flags, Ptr]),
    ("brk", &[Ptr]),
    ("madvise", &[Ptr, Long, Int]),
    ("msync", &[Ptr, Long, Flags]),
    ("mlock", &[Ptr, Long]),
    ("munlock", &[Ptr, Long]),
    // processes and threads
    ("execve", &[Str, Ptr, Ptr]),
    ("execveat", &[Dir, Str, Ptr, Ptr, Flags]),
    ("clone", &[Hex, Ptr, Ptr, Ptr, Ptr]),
    ("clone3", &[Ptr, Long]),
    ("fork", &[]),
    ("vfork", &[]),
    ("exit", &[Int]),
    ("exit_group", &[Int]),
    ("wait4", &[Int, Ptr, Flags, Ptr]),
    ("waitid", &[Int, Int, Ptr, Flags, Ptr]),
    ("getpid", &[]),
    ("getppid", &[]),
    ("gettid", &[]),
    ("getuid", &[]),
    ("geteuid", &[]),
    ("getgid", &[]),
    ("getegid", &[]),
    ("kill", &[Int, Int]),
    ("tkill", &[Int, Int]),
    ("tgkill", &[Int, Int, Int]),
    ("prctl", &[Int, Hex, Hex, Hex, Hex]),
    ("arch_prctl", &[Flags, Hex]),
    ("prlimit64", &[Int, Int, Ptr, Ptr]),
    ("getrlimit", &[Int, Ptr]),
    ("setrlimit", &[Int, Ptr]),
    ("set_tid_address", &[Ptr]),
    ("set_robust_list", &[Ptr, Long]),
    ("rseq", &[Ptr, Int, Flags, Flags]),
    ("sched_yield", &[]),
    ("sched_getaffinity", &[Int, Long, Ptr]),
    ("sched_setaffinity", &[Int, Long, Ptr]),
    ("uname", &[Ptr]),
    ("sysinfo", &[Ptr]),
    ("getrandom", &[Ptr, Long, Flags]),
    ("umask", &[Flags]),
    // signals
    ("rt_sigaction", &[Int, Ptr, Ptr, Long]),
    ("rt_sigprocmask", &[Int, Ptr, Ptr, Long]),
    ("rt_sigreturn", &[]),
    ("sigaltstack", &[Ptr, Ptr]),
    // time and waiting
    ("nanosleep", &[Ptr, Ptr]),
    ("clock_nanosleep", &[Int, Flags, Ptr, Ptr]),
    ("clock_gettime", &[Int, Ptr]),
    ("gettimeofday", &[Ptr, Ptr]),
    ("futex", &[Ptr, Flags, Int, Ptr, Ptr, Int]),
    ("poll", &[Ptr, Long, Int]),
    ("ppoll", &[Ptr, Long, Ptr, Ptr, Long]),
    ("select", &[Int, Ptr, Ptr, Ptr, Ptr]),
    ("pselect6", &[Int, Ptr, Ptr, Ptr, Ptr, Ptr]),
    ("epoll_create", &[Int]),
    ("epoll_create1", &[Flags]),
    ("epoll_ctl", &[Int, Int, Int, Ptr]),
    ("epoll_wait", &[Int, Ptr, Int, Int]),
    ("epoll_pwait", &[Int, Ptr, Int, Int, Ptr, Long]),
    ("eventfd", &[Int]),
    ("eventfd2", &[Int, Flags]),
    ("timerfd_create", &[Int, Flags]),
    ("signalfd4", &[Int, Ptr, Long, Flags]),
    ("inotify_init1", &[Flags]),
    ("inotify_add_watch", &[Int, Str, Flags]),
    // network
    ("socket", &[Int, Int, Int]),
    ("socketpair", &[Int, Int, Int, Ptr]),
    ("connect", &[Int, Ptr, Int]),
    ("bind", &[Int, Ptr, Int]),
    ("listen", &[Int, Int]),
    ("accept", &[Int, Ptr, Ptr]),
    ("accept4", &[Int, Ptr, Ptr, Flags]),
    ("sendto", &[Int, Ptr, Long, Flags, Ptr, Int]),
    ("recvfrom", &[Int, Ptr, Long, Flags, Ptr, Ptr]),
    ("sendmsg", &[Int, Ptr, Flags]),
    ("recvmsg", &[Int, Ptr, Flags]),
    ("shutdown", &[Int, Int]),
    ("setsockopt", &[Int, Int, Int, Ptr, Int]),
    ("getsockopt", &[Int, Int, Int, Ptr, Ptr]),
    ("getsockname", &[Int, Ptr, Ptr]),
    ("getpeername", &[Int, Ptr, Ptr]),
];

/// Names of the error numbers a program is likely to meet. They are the same numbers on
/// x86-64 and RISC-V. The last four never reach the program: the kernel restarts the call
/// or turns them into EINTR, but the debugger sees them where the call returns.
const ERRORS: &[(i64, &str)] = &[
    (1, "EPERM"),
    (2, "ENOENT"),
    (3, "ESRCH"),
    (4, "EINTR"),
    (5, "EIO"),
    (6, "ENXIO"),
    (7, "E2BIG"),
    (8, "ENOEXEC"),
    (9, "EBADF"),
    (10, "ECHILD"),
    (11, "EAGAIN"),
    (12, "ENOMEM"),
    (13, "EACCES"),
    (14, "EFAULT"),
    (16, "EBUSY"),
    (17, "EEXIST"),
    (18, "EXDEV"),
    (19, "ENODEV"),
    (20, "ENOTDIR"),
    (21, "EISDIR"),
    (22, "EINVAL"),
    (23, "ENFILE"),
    (24, "EMFILE"),
    (25, "ENOTTY"),
    (26, "ETXTBSY"),
    (27, "EFBIG"),
    (28, "ENOSPC"),
    (29, "ESPIPE"),
    (30, "EROFS"),
    (31, "EMLINK"),
    (32, "EPIPE"),
    (33, "EDOM"),
    (34, "ERANGE"),
    (35, "EDEADLK"),
    (36, "ENAMETOOLONG"),
    (37, "ENOLCK"),
    (38, "ENOSYS"),
    (39, "ENOTEMPTY"),
    (40, "ELOOP"),
    (61, "ENODATA"),
    (62, "ETIME"),
    (71, "EPROTO"),
    (75, "EOVERFLOW"),
    (84, "EILSEQ"),
    (88, "ENOTSOCK"),
    (89, "EDESTADDRREQ"),
    (90, "EMSGSIZE"),
    (91, "EPROTOTYPE"),
    (92, "ENOPROTOOPT"),
    (93, "EPROTONOSUPPORT"),
    (95, "EOPNOTSUPP"),
    (97, "EAFNOSUPPORT"),
    (98, "EADDRINUSE"),
    (99, "EADDRNOTAVAIL"),
    (100, "ENETDOWN"),
    (101, "ENETUNREACH"),
    (103, "ECONNABORTED"),
    (104, "ECONNRESET"),
    (105, "ENOBUFS"),
    (106, "EISCONN"),
    (107, "ENOTCONN"),
    (110, "ETIMEDOUT"),
    (111, "ECONNREFUSED"),
    (113, "EHOSTUNREACH"),
    (114, "EALREADY"),
    (115, "EINPROGRESS"),
    (116, "ESTALE"),
    (122, "EDQUOT"),
    (125, "ECANCELED"),
    (512, "ERESTARTSYS"),
    (513, "ERESTARTNOINTR"),
    (514, "ERESTARTNOHAND"),
    (516, "ERESTART_RESTARTBLOCK"),
];

/// Calls whose result is an address.
const RETURN_ADDRESS: [&str; 4] = ["mmap", "mremap", "brk", "shmat"];

/// Calls that do not come back: the process, or the thread, ends in them.
pub fn never_returns(name: &str) -> bool {
    name == "exit" || name == "exit_group"
}

/// Expressions for the six argument registers, as one array, and for the register
/// with the result, on the architecture GDB names in a stop record's frame.
pub fn registers(arch: &str) -> Option<(&'static str, &'static str)> {
    if arch.starts_with("i386:x86-64") {
        Some(("{(long)$rdi, (long)$rsi, (long)$rdx, (long)$r10, (long)$r8, (long)$r9}", "(long)$rax"))
    } else if arch.starts_with("riscv") {
        Some(("{(long)$a0, (long)$a1, (long)$a2, (long)$a3, (long)$a4, (long)$a5}", "(long)$a0"))
    } else {
        None
    }
}

/// The numbers of an array as GDB prints it: `{-100, 140737353999486, 0, 0, 0, 0}`.
pub fn parse_values(text: &str) -> Option<Vec<i64>> {
    let inner = text.trim().strip_prefix('{')?.strip_suffix('}')?;
    inner.split(',').map(|v| v.trim().parse::<i64>().ok()).collect()
}

/// The string in what GDB prints for a `char *`: `0x7ffe5e1a "text"` gives `text`, as
/// GDB escaped it. None when there is no string there.
pub fn quoted(value: &str) -> Option<String> {
    let start = value.find('"')?;
    let end = value.rfind('"')?;
    if end <= start {
        return None;
    }
    let more = if value[end + 1..].trim_start().starts_with("...") { "…" } else { "" };
    Some(format!("{}{more}", &value[start + 1..end]))
}

fn hex(value: i64) -> String {
    if value == 0 {
        "0".into()
    } else {
        format!("{:#x}", value as u64)
    }
}

/// `openat(AT_FDCWD, "/etc/hostname", 0, 0)`: the call as the program made it.
/// `string_at` reads the string at an address of the program.
pub fn call_text(name: &str, registers: &[i64], mut string_at: impl FnMut(u64) -> Option<String>) -> String {
    const UNKNOWN: [Arg; 6] = [Hex; 6];
    let kinds: &[Arg] = SIGNATURES.iter().find(|(n, _)| *n == name).map(|(_, k)| *k).unwrap_or(&UNKNOWN);
    let shown: Vec<String> = kinds
        .iter()
        .enumerate()
        .map(|(i, kind)| {
            let value = registers.get(i).copied().unwrap_or(0);
            match kind {
                Int => (value as i32).to_string(),
                Long => value.to_string(),
                Dir if value as i32 == -100 => "AT_FDCWD".into(),
                Dir => (value as i32).to_string(),
                Flags => hex(value as u32 as i64),
                Hex => hex(value),
                Ptr if value == 0 => "NULL".into(),
                Ptr => hex(value),
                Str if value == 0 => "NULL".into(),
                Str => match string_at(value as u64) {
                    Some(text) => format!("\"{text}\""),
                    None => hex(value),
                },
            }
        })
        .collect();
    format!("{name}({})", shown.join(", "))
}

/// What a call returned, the way `strace` writes it: `3`, `-1 ENOENT`, `0x7f2a1c000000`.
pub fn result_text(name: &str, value: i64) -> String {
    if (-4095..0).contains(&value) {
        return match ERRORS.iter().find(|(number, _)| *number == -value) {
            Some((_, error)) => format!("-1 {error}"),
            None => format!("-1 (error {})", -value),
        };
    }
    if RETURN_ADDRESS.contains(&name) || value > i32::MAX as i64 || value < 0 {
        hex(value)
    } else {
        value.to_string()
    }
}

/// The names and numbers in what GDB says when it makes a catchpoint:
/// `Catchpoint 2 (syscalls 'openat' [56] 'write' [64])`. Empty for `(any syscall)`.
pub fn catch_names(said: &str) -> Vec<(String, i64)> {
    let mut out = Vec::new();
    let mut rest = said;
    while let Some(start) = rest.find('\'') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('\'') else { break };
        let name = &after[..end];
        let tail = after[end + 1..].trim_start();
        let number = tail.strip_prefix('[').and_then(|t| t.split(']').next()).and_then(|n| n.trim().parse::<i64>().ok());
        if let Some(number) = number {
            out.push((name.to_string(), number));
        }
        rest = &after[end + 1..];
    }
    out
}

/// One system call from the log of an emulator.
#[derive(Debug, Clone, PartialEq)]
pub struct Logged {
    /// The thread: 1 for the first one the log mentions, 2 for the next.
    pub thread: i64,
    pub name: String,
    /// The call as the emulator prints it, with the flags it knows by name.
    pub call: String,
    /// What it returned, or why that is not known.
    pub result: String,
}

/// What a call shows for its result when the log does not say which result is its own.
pub const UNCERTAIN: &str = "?";
/// ... when the log ends, or recording does, with the program still in the call.
pub const NO_RETURN: &str = "not seen to return";
/// ... when it is a call that ends the thread.
pub const ENDS: &str = "does not return";

enum Event {
    Entry { tid: i64, name: String, call: String },
    Result(String),
    Unknown { tid: i64, number: i64 },
}

/// The events of one line of `qemu -strace`. A line is normally one call with its
/// result: `1234 openat(AT_FDCWD,"/etc/hostname",O_RDONLY) = 3`. But the emulator writes
/// the call before it is made and the result after, so with several threads one thread's
/// call can be followed by another's on the same line, and a result can come on a line
/// of its own.
fn events(line: &str) -> Vec<Event> {
    let mut out = Vec::new();
    let mut rest = line;
    loop {
        if let Some(result) = rest.strip_prefix(" = ") {
            out.push(Event::Result(result.trim().to_string()));
            break;
        }
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || !rest[digits..].starts_with(' ') {
            break;
        }
        let Ok(tid) = rest[..digits].parse::<i64>() else { break };
        let after = &rest[digits + 1..];
        if let Some(number) = after.strip_prefix("Unknown syscall ") {
            if let Ok(number) = number.trim().parse::<i64>() {
                out.push(Event::Unknown { tid, number });
            }
            break;
        }
        let name_len = after.bytes().take_while(|b| b.is_ascii_alphanumeric() || *b == b'_').count();
        if name_len == 0 || !after[name_len..].starts_with('(') {
            break;
        }
        // The closing parenthesis of the call: not one inside a string or a nested pair.
        let mut depth = 0i32;
        let mut quoted = false;
        let mut escaped = false;
        let mut close = None;
        for (i, c) in after.char_indices().skip(name_len) {
            if quoted {
                match c {
                    _ if escaped => escaped = false,
                    '\\' => escaped = true,
                    '"' => quoted = false,
                    _ => {}
                }
                continue;
            }
            match c {
                '"' => quoted = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = close.map(|i| i + 1).unwrap_or(after.len());
        out.push(Event::Entry { tid, name: after[..name_len].to_string(), call: after[..end].to_string() });
        rest = &after[end..];
        if rest.is_empty() {
            break;
        }
    }
    out
}

/// A result as the emulator prints it, in the words of [`result_text`]:
/// `3`, `-1 errno=2 (No such file or directory)` as `-1 ENOENT`.
fn logged_result(text: &str) -> String {
    if let Some(rest) = text.strip_prefix("-1 errno=") {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let number = rest[..digits].parse::<i64>().unwrap_or(0);
        return match ERRORS.iter().find(|(n, _)| *n == number && number < 512) {
            Some((_, error)) => format!("-1 {error}"),
            // Not an error of the program's world: the emulator's own word for it.
            None => rest[digits..].trim().trim_start_matches('(').trim_end_matches(')').to_string(),
        };
    }
    text.split_whitespace().next().unwrap_or("").to_string()
}

struct Open {
    tid: i64,
    /// Where the call is kept, if it is one that was asked for.
    slot: Option<usize>,
    /// The thread has made its next call, so this one's result is among `candidates`.
    closed: bool,
    /// Results printed since the call that no call has been given yet.
    candidates: Vec<usize>,
}

/// Reads the log an emulator keeps of the system calls of its program, and finds for
/// each call the result that is its own.
///
/// The log names the thread of a call but not of a result. With one thread that does
/// not matter. With several, a result belongs to one of the calls that are under way,
/// and which one is settled by what the log shows later: a thread cannot make its next
/// call before the last one returned, so that result is among those printed in between.
/// Where exactly one is left there, it is that one; where several are and they say the
/// same, the call returned that; otherwise the result is shown as not known.
pub struct EmulatorLog<F: FnMut(&str) -> bool> {
    /// Asked for each call by name: is it one to keep?
    wanted: F,
    names: std::collections::HashMap<i64, String>,
    calls: Vec<Logged>,
    open: Vec<Open>,
    results: std::collections::HashMap<usize, String>,
    next_result: usize,
    threads: Vec<i64>,
}

impl<F: FnMut(&str) -> bool> EmulatorLog<F> {
    /// `names` are the system calls by number, for the ones the emulator does not know
    /// and logs as a number.
    pub fn new(names: &[(String, i64)], wanted: F) -> Self {
        EmulatorLog {
            wanted,
            names: names.iter().map(|(name, number)| (*number, name.clone())).collect(),
            calls: Vec::new(),
            open: Vec::new(),
            results: std::collections::HashMap::new(),
            next_result: 0,
            threads: Vec::new(),
        }
    }

    fn thread(&mut self, tid: i64) -> i64 {
        match self.threads.iter().position(|t| *t == tid) {
            Some(i) => i as i64 + 1,
            None => {
                self.threads.push(tid);
                self.threads.len() as i64
            }
        }
    }

    fn keep(&mut self, tid: i64, name: &str, call: String, result: &str) -> Option<usize> {
        // Threads are numbered as the log comes to them, whether their calls are kept or not.
        let thread = self.thread(tid);
        if !(self.wanted)(name) {
            return None;
        }
        self.calls.push(Logged { thread, name: name.to_string(), call, result: result.to_string() });
        Some(self.calls.len() - 1)
    }

    /// Calls that were kept and still wait for their result.
    pub fn waiting(&self) -> usize {
        self.open.iter().filter(|o| o.slot.is_some()).count()
    }

    fn set(&mut self, slot: Option<usize>, result: &str) {
        if let Some(slot) = slot {
            self.calls[slot].result = result.to_string();
        }
    }

    /// Give the call at `index` the result `id`, which then is nobody else's.
    fn give(&mut self, index: usize, id: usize) {
        let open = self.open.remove(index);
        if let Some(text) = self.results.remove(&id) {
            self.set(open.slot, &text);
        }
        for other in &mut self.open {
            other.candidates.retain(|c| *c != id);
        }
    }

    /// Settle the calls whose thread has moved on, as far as the results allow.
    fn settle(&mut self) {
        loop {
            let found = self.open.iter().position(|o| o.closed && o.candidates.len() <= 1);
            let Some(index) = found else { break };
            match self.open[index].candidates.first().copied() {
                Some(id) => self.give(index, id),
                None => {
                    let open = self.open.remove(index);
                    self.set(open.slot, UNCERTAIN);
                }
            }
        }
        // Several results left for one call: if they all say the same, it returned that.
        // None of them is used up, since one of them is another call's.
        let mut index = 0;
        while index < self.open.len() {
            let open = &self.open[index];
            let first = open.candidates.first().and_then(|id| self.results.get(id)).cloned();
            let same = open.closed && first.is_some() && open.candidates.iter().all(|id| self.results.get(id) == first.as_ref());
            if same {
                let open = self.open.remove(index);
                self.set(open.slot, &first.unwrap_or_default());
            } else {
                index += 1;
            }
        }
        // Calls that stay undecided are not kept forever: a long log would fill with them.
        while self.open.iter().filter(|o| o.closed).count() > 64 {
            if let Some(index) = self.open.iter().position(|o| o.closed) {
                let open = self.open.remove(index);
                self.set(open.slot, UNCERTAIN);
            }
        }
    }

    /// Read one line of the log.
    pub fn line(&mut self, line: &str) {
        for event in events(line) {
            match event {
                Event::Unknown { tid, number } => {
                    // The emulator does not have this call: the program gets ENOSYS.
                    let name = self.names.get(&number).cloned().unwrap_or_else(|| format!("syscall_{number}"));
                    self.keep(tid, &name, format!("{name}(?)"), "-1 ENOSYS");
                }
                Event::Entry { tid, name, call } => {
                    if let Some(previous) = self.open.iter_mut().find(|o| o.tid == tid && !o.closed) {
                        previous.closed = true;
                    }
                    let ends = never_returns(&name);
                    let slot = self.keep(tid, &name, call, if ends { ENDS } else { NO_RETURN });
                    if !ends {
                        self.open.push(Open { tid, slot, closed: false, candidates: Vec::new() });
                    }
                    self.settle();
                }
                Event::Result(text) => {
                    let text = logged_result(&text);
                    let under_way: Vec<usize> = (0..self.open.len()).filter(|i| !self.open[*i].closed).collect();
                    match under_way.as_slice() {
                        [] => {}
                        [only] => {
                            let open = self.open.remove(*only);
                            self.set(open.slot, &text);
                        }
                        several => {
                            let id = self.next_result;
                            self.next_result += 1;
                            self.results.insert(id, text);
                            for index in several {
                                self.open[*index].candidates.push(id);
                            }
                        }
                    }
                }
            }
        }
    }

    /// The calls that were kept, in the order they were made.
    pub fn finish(mut self) -> Vec<Logged> {
        self.settle();
        // Calls the program was still in when the log ended. With nothing printed since,
        // a call did not return, and keeps saying so. Otherwise one of those results may
        // be its own, or none is: only a call that is alone with one result has it.
        self.open.retain(|o| o.closed || !o.candidates.is_empty());
        if let [only] = self.open.as_slice() {
            if !only.closed && only.candidates.len() == 1 {
                let id = only.candidates[0];
                self.give(0, id);
            }
        }
        for open in std::mem::take(&mut self.open) {
            self.set(open.slot, UNCERTAIN);
        }
        self.calls
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_read_like_the_source_that_made_them() {
        let strings = |address: u64| (address == 0x5000).then(|| "/etc/hostname".to_string());
        assert_eq!(call_text("openat", &[-100, 0x5000, 0x80000, 0, 7, 7], strings), "openat(AT_FDCWD, \"/etc/hostname\", 0x80000, 0)");
        assert_eq!(call_text("read", &[3, 0x7ffd_0000_1000, 4096], strings), "read(3, 0x7ffd00001000, 4096)");
        assert_eq!(call_text("getpid", &[1, 2, 3, 4, 5, 6], strings), "getpid()");
        // A string that cannot be read is an address; no string at all is NULL.
        assert_eq!(call_text("unlink", &[0x6000], strings), "unlink(0x6000)");
        assert_eq!(call_text("chdir", &[0], strings), "chdir(NULL)");
        assert_eq!(call_text("openat", &[5, 0x5000, 0, 0], strings), "openat(5, \"/etc/hostname\", 0, 0)");
        // An `int` is the low half of its register: x86-64 leaves the rest clear, RISC-V
        // fills it with the sign.
        assert_eq!(call_text("openat", &[0xffff_ff9c, 0x5000, 0, 0], strings), "openat(AT_FDCWD, \"/etc/hostname\", 0, 0)");
        assert_eq!(call_text("close", &[0xffff_ffff], strings), "close(-1)");
        assert_eq!(call_text("ioctl", &[1, 0xffff_ffff_8004_5430u64 as i64, 0], strings), "ioctl(1, 0x80045430, 0)");
        assert_eq!(call_text("lseek", &[3, -4096, 1], strings), "lseek(3, -4096, 1)");
        // A call abyss has no description of shows the six registers.
        assert_eq!(call_text("landlock_add_rule", &[1, 2, 0, 0, 0, 0x10], strings), "landlock_add_rule(0x1, 0x2, 0, 0, 0, 0x10)");
        // Every description fits the registers there are.
        assert!(SIGNATURES.iter().all(|(_, kinds)| kinds.len() <= 6));
    }

    #[test]
    fn results_name_the_error() {
        assert_eq!(result_text("openat", 3), "3");
        assert_eq!(result_text("openat", -2), "-1 ENOENT");
        assert_eq!(result_text("connect", -111), "-1 ECONNREFUSED");
        assert_eq!(result_text("read", -512), "-1 ERESTARTSYS");
        assert_eq!(result_text("ioctl", -4000), "-1 (error 4000)");
        assert_eq!(result_text("mmap", 0x7f2a_1c00_0000), "0x7f2a1c000000");
        assert_eq!(result_text("brk", 0), "0");
        assert_eq!(result_text("write", 13), "13");
        assert!(never_returns("exit_group") && !never_returns("execve"));
    }

    #[test]
    fn reads_what_gdb_prints() {
        assert_eq!(parse_values("{-100, 140737353999486, 524288, 0, 0, 0}"), Some(vec![-100, 140737353999486, 524288, 0, 0, 0]));
        assert_eq!(parse_values("<error: No registers.>"), None);
        assert_eq!(quoted("0x7ffff7fee47e \"/etc/ld.so.cache\"").as_deref(), Some("/etc/ld.so.cache"));
        assert_eq!(quoted("0x5000 \"a \\\"quoted\\\" name\"").as_deref(), Some("a \\\"quoted\\\" name"));
        assert_eq!(quoted("0x5000 \"very long\"...").as_deref(), Some("very long…"));
        assert_eq!(quoted("0x0"), None);
        assert_eq!(quoted("0x5000 <error: Cannot access memory at address 0x5000>"), None);
        assert!(registers("i386:x86-64").unwrap().1.contains("rax"));
        assert!(registers("riscv:rv64").unwrap().0.contains("$a5"));
        assert!(registers("aarch64").is_none());
    }

    #[test]
    fn reads_the_names_of_a_catchpoint() {
        assert_eq!(catch_names("Catchpoint 2 (syscall 'openat' [257])\n"), [("openat".to_string(), 257)]);
        let several = catch_names("Catchpoint 3 (syscalls 'openat' [56] 'write' [64] 'clone3' [435])");
        assert_eq!(several.len(), 3);
        assert_eq!(several[2], ("clone3".to_string(), 435));
        assert!(catch_names("Catchpoint 1 (any syscall)").is_empty());
    }

    fn read(log: &str) -> Vec<Logged> {
        let mut reader = EmulatorLog::new(&[("clone3".to_string(), 435)], |_| true);
        for line in log.lines() {
            reader.line(line);
        }
        reader.finish()
    }

    fn shown(calls: &[Logged]) -> Vec<String> {
        calls.iter().map(|c| format!("{} {} -> {}", c.thread, c.call, c.result)).collect()
    }

    #[test]
    fn reads_the_log_of_an_emulator() {
        // One thread: each call has its result on its line.
        let calls = read(
            "953761 openat(AT_FDCWD,\"/etc/no-such-config\",O_RDONLY) = -1 errno=2 (No such file or directory)
953761 openat(AT_FDCWD,\"/etc/hostname\",O_RDONLY) = 3
953761 rt_sigprocmask(SIG_BLOCK,[SIGHUP SIGINT],0x00007f91d93adeb0,8) = 0 (oldset=[])
953761 mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0) = 0x00007f91c9ffe000
953761 Unknown syscall 435
--- SIGUSR1 {si_signo=SIGUSR1, si_code=SI_TKILL, si_pid=957472, si_uid=1000} ---
953761 write(1,0x5555674a,11) = 11
953761 rt_sigreturn(0xb) = -1 errno=513 (Successful exit from sigreturn)
953761 unlink(\"a (b) \\\" c\") = 0
953761 exit_group(0)
",
        );
        assert_eq!(
            shown(&calls),
            [
                "1 openat(AT_FDCWD,\"/etc/no-such-config\",O_RDONLY) -> -1 ENOENT",
                "1 openat(AT_FDCWD,\"/etc/hostname\",O_RDONLY) -> 3",
                "1 rt_sigprocmask(SIG_BLOCK,[SIGHUP SIGINT],0x00007f91d93adeb0,8) -> 0",
                "1 mmap(NULL,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0) -> 0x00007f91c9ffe000",
                "1 clone3(?) -> -1 ENOSYS",
                "1 write(1,0x5555674a,11) -> 11",
                "1 rt_sigreturn(0xb) -> Successful exit from sigreturn",
                "1 unlink(\"a (b) \\\" c\") -> 0",
                "1 exit_group(0) -> does not return",
            ]
        );
        assert_eq!(calls[0].name, "openat");
        // A program that is ended inside a call.
        let calls = read("7 write(1,0x55559010,9) = 9\n7 clock_nanosleep(CLOCK_REALTIME,0,{tv_sec = 30,tv_nsec = 0},{tv_sec = 30,tv_nsec = 0})");
        assert_eq!(calls[1].result, NO_RETURN);
    }

    /// The shape of a run of a program with two threads that write and sleep in turn
    /// while the first thread waits for them, as qemu-riscv64 11.0 logged it; the sleeps
    /// are given results of their own here so that it shows where each one ends up.
    /// Thread 1's `clone` shares a line with thread 2's `write` and has its result after
    /// the call thread 2 makes next; a sleep ends while the other thread's next call is
    /// being printed, or on a line of its own.
    const THREADS: &str = "1 clone(CLONE_VM|CLONE_THREAD,child_stack=0x7f91caffda70)2 write(4,0x555568f1,1) = 1
2 clock_nanosleep(CLOCK_REALTIME,0,{tv_sec = 0,tv_nsec = 2000000},NULL) = 953638
1 rt_sigprocmask(SIG_SETMASK,[],NULL,8) = 0
1 futex(0x00007f91cbfff5c8,FUTEX_WAIT_BITSET,2,NULL,NULL,FUTEX_BITSET_MATCH_ANY)3 rt_sigprocmask(SIG_SETMASK,[],NULL,8) = 0
3 openat(AT_FDCWD,\"/dev/null\",O_WRONLY) = 5
3 write(5,0x555568f1,1) = 1
3 clock_nanosleep(CLOCK_REALTIME,0,{tv_sec = 0,tv_nsec = 2000000},NULL) = 22
2 write(4,0x555568f1,1) = 1
2 clock_nanosleep(CLOCK_REALTIME,0,{tv_sec = 0,tv_nsec = 2000000},NULL) = 33
3 write(5,0x555568f1,1) = 1
3 close(5) = 0
3 exit(0)
 = 44
2 close(4) = 0
2 exit(0)
 = 0
1 write(1,0x55559250,7) = 7
1 exit_group(0)
";

    #[test]
    fn finds_whose_result_it_is_when_threads_are_in_calls_together() {
        let calls = read(THREADS);
        assert_eq!(
            shown(&calls),
            [
                // Not the 1 next to it: that is the write's, which thread 2 had to have
                // back before it could go to sleep.
                "1 clone(CLONE_VM|CLONE_THREAD,child_stack=0x7f91caffda70) -> 953638",
                "2 write(4,0x555568f1,1) -> 1",
                // Not the 953638 next to it, which is the clone's: the 22 that was
                // printed when thread 3 was about to sleep.
                "2 clock_nanosleep(CLOCK_REALTIME,0,{tv_sec = 0,tv_nsec = 2000000},NULL) -> 22",
                "1 rt_sigprocmask(SIG_SETMASK,[],NULL,8) -> 0",
                // It waited until both threads were gone: the 0 on a line of its own.
                "1 futex(0x00007f91cbfff5c8,FUTEX_WAIT_BITSET,2,NULL,NULL,FUTEX_BITSET_MATCH_ANY) -> 0",
                "3 rt_sigprocmask(SIG_SETMASK,[],NULL,8) -> 0",
                "3 openat(AT_FDCWD,\"/dev/null\",O_WRONLY) -> 5",
                "3 write(5,0x555568f1,1) -> 1",
                "3 clock_nanosleep(CLOCK_REALTIME,0,{tv_sec = 0,tv_nsec = 2000000},NULL) -> 33",
                "2 write(4,0x555568f1,1) -> 1",
                // After thread 3 was gone, on a line of its own.
                "2 clock_nanosleep(CLOCK_REALTIME,0,{tv_sec = 0,tv_nsec = 2000000},NULL) -> 44",
                "3 write(5,0x555568f1,1) -> 1",
                "3 close(5) -> 0",
                "3 exit(0) -> does not return",
                "2 close(4) -> 0",
                "2 exit(0) -> does not return",
                "1 write(1,0x55559250,7) -> 7",
                "1 exit_group(0) -> does not return",
            ]
        );
    }

    #[test]
    fn a_result_that_could_be_either_call_s_is_not_given_to_one() {
        // Both threads are in a call and two different results follow before either
        // thread does anything else: nothing says which is whose.
        let calls = read("1 read(3,0x1000,64)2 read(4,0x2000,64) = 10\n = 20\n1 close(3) = 0\n2 close(4) = 0\n");
        assert_eq!(shown(&calls)[..2], ["1 read(3,0x1000,64) -> ?", "2 read(4,0x2000,64) -> ?"]);
        // The same with one result for both: they returned that.
        let calls = read("1 read(3,0x1000,64)2 read(4,0x2000,64) = 10\n = 10\n1 close(3)2 close(4) = 0\n = 0\n");
        assert_eq!(shown(&calls)[..2], ["1 read(3,0x1000,64) -> 10", "2 read(4,0x2000,64) -> 10"]);
        // Only the calls that are asked for are kept; the others still take their results.
        let mut reader = EmulatorLog::new(&[], |name| name == "openat");
        for line in THREADS.lines() {
            reader.line(line);
        }
        assert_eq!(reader.waiting(), 0);
        assert_eq!(shown(&reader.finish()), ["3 openat(AT_FDCWD,\"/dev/null\",O_WRONLY) -> 5"]);
    }
}
