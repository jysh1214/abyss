//! Reader for the text reports of AddressSanitizer, UndefinedBehaviorSanitizer,
//! ThreadSanitizer and LeakSanitizer. Turns each report into a finding whose stacks keep
//! their roles (access / allocated / freed / previous ...), so they can be queried instead
//! of re-read.

use abyss_db::{NewFinding, NewFrame};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SanFrame {
    pub function: Option<String>,
    pub file: Option<String>,
    pub line: Option<i64>,
    pub col: Option<i64>,
    pub addr: Option<u64>,
    pub module: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    /// asan | ubsan | tsan | leak
    pub facet: String,
    /// heap-buffer-overflow, invalid-shift-exponent, data-race ...
    pub rule: String,
    pub message: String,
    /// (role, frames) in the order they appear in the report.
    pub stacks: Vec<(String, Vec<SanFrame>)>,
    /// Descriptive lines of the report (what the address is, which global, ...).
    pub detail: Vec<String>,
}

fn split_location(token: &str) -> Option<(String, i64, Option<i64>)> {
    // path:line or path:line:col, path may itself contain ':'
    let (head, last) = token.rsplit_once(':')?;
    let last: i64 = last.parse().ok()?;
    match head.rsplit_once(':') {
        Some((path, line)) if line.chars().all(|c| c.is_ascii_digit()) && !line.is_empty() => {
            Some((path.to_string(), line.parse().ok()?, Some(last)))
        }
        _ => Some((head.to_string(), last, None)),
    }
}

/// One `#N ...` line. Handles the ASan/UBSan shape (`#0 0xADDR in FUNC FILE:L:C`,
/// `#0 0xADDR in FUNC (MODULE+0xOFF)`, `#0 0xADDR  (MODULE+0xOFF)`) and the TSan shape
/// (`#0 FUNC FILE:L:C (MODULE+0xOFF)`).
pub fn parse_frame(line: &str) -> Option<SanFrame> {
    let t = line.trim();
    let rest = t.strip_prefix('#')?;
    let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let mut rest = rest[digits..].trim();
    let mut frame = SanFrame::default();

    if let Some(idx) = rest.rfind(" (BuildId:") {
        rest = rest[..idx].trim_end();
    }
    if let Some(hex) = rest.strip_prefix("0x") {
        let end = hex.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(hex.len());
        frame.addr = u64::from_str_radix(&hex[..end], 16).ok();
        rest = hex[end..].trim_start();
        rest = rest.strip_prefix("in ").unwrap_or(rest).trim();
    }
    // Trailing "(module+0xoff)".
    if rest.ends_with(')') {
        if let Some(open) = rest.rfind('(') {
            let inner = &rest[open + 1..rest.len() - 1];
            if inner.contains("+0x") {
                frame.module = inner.rsplit_once("+0x").map(|(m, _)| m.to_string());
                rest = rest[..open].trim_end();
            }
        }
    }
    // What is left is "FUNC FILE:LINE[:COL]", "FUNC" or nothing. Function names may
    // contain spaces (C++), so the location is taken from the right.
    if let Some((func, loc)) = rest.rsplit_once(' ') {
        if let Some((file, line_no, col)) = split_location(loc) {
            frame.function = Some(func.trim().to_string());
            frame.file = Some(file);
            frame.line = Some(line_no);
            frame.col = col;
            return Some(frame);
        }
        // Debug info without line numbers gives "FUNC FILE": a bare source file name.
        const SOURCE_SUFFIXES: [&str; 10] = [".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".S", ".s", ".inc", ".rs"];
        if SOURCE_SUFFIXES.iter().any(|ext| loc.ends_with(ext)) && !loc.contains('(') {
            frame.function = Some(func.trim().to_string());
            frame.file = Some(loc.to_string());
            return Some(frame);
        }
    }
    if !rest.is_empty() {
        match split_location(rest) {
            Some((file, line_no, col)) if rest.starts_with('/') => {
                frame.file = Some(file);
                frame.line = Some(line_no);
                frame.col = col;
            }
            _ => frame.function = Some(rest.to_string()),
        }
    }
    Some(frame)
}

/// True for frames inside the sanitizer runtime or its interceptors.
fn is_runtime_frame(f: &SanFrame) -> bool {
    let func = f.function.as_deref().unwrap_or("");
    let file = f.file.as_deref().unwrap_or("");
    file.contains("/compiler-rt/")
        || file.contains("/libsanitizer/")
        || func.starts_with("__asan")
        || func.starts_with("__interceptor")
        || func.starts_with("__sanitizer")
        || func.starts_with("__ubsan")
        || func.starts_with("__tsan")
}

/// True for a frame of the runtime's own machinery, as opposed to one of its stand-ins
/// for a library function, which the program calls (`malloc`, `strdup`).
fn is_runtime_internal(f: &SanFrame) -> bool {
    let func = f.function.as_deref().unwrap_or("");
    let file = f.file.as_deref().unwrap_or("");
    ["__sanitizer::", "__asan::", "__ubsan::", "__lsan::", "__tsan::"].iter().any(|ns| func.starts_with(ns))
        || file.contains("/sanitizer_common/sanitizer_symbolizer")
}

impl Report {
    /// Memory the sanitizer runtime allocated for itself and kept: to print the name of
    /// a C++ type it has the C++ library demangle it, and that library allocates with
    /// the program's `malloc`. It is not a leak of the program.
    fn is_leak_of_the_runtime(&self) -> bool {
        self.facet == "leak" && self.stacks.iter().any(|(_, frames)| frames.iter().any(is_runtime_internal))
    }

    /// The frame a reader should look at first: the innermost frame of the first stack
    /// that is in the program rather than in the sanitizer runtime.
    pub fn primary(&self) -> Option<&SanFrame> {
        let (_, frames) = self.stacks.first()?;
        frames
            .iter()
            .find(|f| f.file.is_some() && !is_runtime_frame(f))
            .or_else(|| frames.iter().find(|f| !is_runtime_frame(f)))
            .or_else(|| frames.first())
    }

    pub fn into_finding(self, variant_id: Option<i64>, run_id: Option<i64>) -> NewFinding {
        let primary = self.primary().cloned().unwrap_or_default();
        let mut frames = Vec::new();
        for (role, stack) in &self.stacks {
            for f in stack {
                frames.push(NewFrame {
                    stack: role.clone(),
                    function: f.function.clone(),
                    file: f.file.clone(),
                    line: f.line,
                    addr: f.addr,
                    module: f.module.clone(),
                    note: None,
                });
            }
        }
        // A leak costs memory; the other reports are about memory or values being wrong.
        let severity = if self.facet == "leak" { "warning" } else { "error" };
        NewFinding {
            facet: self.facet,
            rule: self.rule,
            severity: severity.into(),
            message: self.message,
            file: primary.file,
            line: primary.line,
            col: primary.col,
            function: primary.function,
            variant_id,
            run_id,
            detail: if self.detail.is_empty() { None } else { Some(serde_json::json!({ "report": self.detail })) },
            frames,
        }
    }
}

/// Every report found in `text` (the concatenated sanitizer logs of one run).
pub fn parse_reports(text: &str) -> Vec<Report> {
    let mut out: Vec<Report> = Vec::new();
    let mut open = false; // still inside the descriptive part of the last report
    for raw in text.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim();

        if let Some(rest) = trimmed.split("ERROR: AddressSanitizer: ").nth(1) {
            let mut words = rest.split_whitespace();
            let first = words.next().unwrap_or("error");
            let rule = if first == "attempting" { words.next().unwrap_or("error") } else { first };
            out.push(Report {
                facet: "asan".into(),
                rule: rule.trim_end_matches(':').to_string(),
                message: rest.split(" at pc ").next().unwrap_or(rest).to_string(),
                ..Default::default()
            });
            open = true;
            continue;
        }
        // LeakSanitizer lists one group of leaked objects after the other, each with the
        // stack that allocated them: "Direct leak of 15 byte(s) in 3 object(s) allocated
        // from:". An indirect leak is memory only a leaked object still pointed to.
        if trimmed.contains("ERROR: LeakSanitizer: detected memory leaks") {
            open = false;
            continue;
        }
        let leak = trimmed
            .strip_prefix("Direct leak of ")
            .map(|r| (true, r))
            .or_else(|| trimmed.strip_prefix("Indirect leak of ").map(|r| (false, r)));
        if let Some((direct, rest)) = leak {
            let mut numbers = rest.split_whitespace().filter_map(|w| w.parse::<u64>().ok());
            let (bytes, objects) = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
            let what = format!(
                "{bytes} byte{} in {objects} object{} allocated here {} never freed",
                if bytes == 1 { "" } else { "s" },
                if objects == 1 { "" } else { "s" },
                if objects == 1 { "was" } else { "were" },
            );
            out.push(Report {
                facet: "leak".into(),
                rule: if direct { "memory-leak" } else { "indirect-leak" }.into(),
                message: if direct {
                    what
                } else {
                    format!("{what}; only leaked memory still pointed to {}", if objects == 1 { "it" } else { "them" })
                },
                stacks: vec![("allocated".into(), Vec::new())],
                ..Default::default()
            });
            open = true;
            continue;
        }
        if let Some(rest) = trimmed.split("WARNING: ThreadSanitizer: ").nth(1) {
            let kind = rest.split(" (pid=").next().unwrap_or(rest).trim();
            out.push(Report {
                facet: "tsan".into(),
                rule: kind.replace(' ', "-"),
                message: kind.to_string(),
                ..Default::default()
            });
            open = true;
            continue;
        }
        if let Some((_, message)) = trimmed.split_once(": runtime error: ") {
            out.push(Report {
                facet: "ubsan".into(),
                rule: "undefined-behavior".into(),
                message: message.to_string(),
                ..Default::default()
            });
            open = true;
            continue;
        }
        if !open {
            continue;
        }
        let Some(report) = out.last_mut() else { continue };

        if trimmed.starts_with('#') {
            if let Some(frame) = parse_frame(trimmed) {
                if report.stacks.is_empty() {
                    report.stacks.push(("access".into(), Vec::new()));
                }
                if let Some((_, frames)) = report.stacks.last_mut() {
                    if frames.len() < 64 {
                        frames.push(frame);
                    }
                }
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("SUMMARY: ") {
            if report.facet == "ubsan" {
                if let Some(kind) = rest.strip_prefix("UndefinedBehaviorSanitizer: ") {
                    if let Some(rule) = kind.split_whitespace().next() {
                        report.rule = rule.to_string();
                    }
                }
            }
            open = false;
            continue;
        }
        if trimmed.starts_with("Shadow bytes") || trimmed.starts_with("====") || trimmed.ends_with("ABORTING") {
            open = false;
            continue;
        }

        // A descriptive line. Some of them introduce the stack that follows.
        let lower = trimmed.to_ascii_lowercase();
        let role = if lower.starts_with("previous ") {
            Some("previous")
        } else if lower.starts_with("read of size") || lower.starts_with("write of size") || lower.starts_with("access of size")
            || lower.starts_with("atomic ")
        {
            Some("access")
        } else if lower.contains("freed by thread") {
            Some("freed")
        } else if lower.contains("allocated by") {
            Some("allocated")
        } else if lower.contains("created by") {
            Some("thread-created")
        } else if lower.starts_with("mutex ") {
            Some("mutex")
        } else if lower.contains("is located in stack of") {
            Some("frame")
        } else {
            None
        };
        if let Some(role) = role {
            // The implicit first stack was opened without a role line (UBSan).
            report.stacks.push((role.to_string(), Vec::new()));
        }
        if report.detail.len() < 24 {
            report.detail.push(trimmed.to_string());
        }
        if report.facet == "asan" {
            // The lines that say what was accessed and which object it belongs to.
            let part = if lower.starts_with("read of size") || lower.starts_with("write of size") {
                Some(trimmed.split(" thread T").next().unwrap_or(trimmed))
            } else if lower.contains("is located") {
                Some(trimmed)
            } else if lower.contains("<== memory access") {
                Some(trimmed.split(" <==").next().unwrap_or(trimmed))
            } else {
                None
            };
            if let Some(part) = part {
                report.message.push_str("; ");
                report.message.push_str(part);
            }
        }
        if report.facet == "tsan" && lower.starts_with("location is ") {
            report.message.push_str("; ");
            report.message.push_str(trimmed);
        }
    }
    for report in &mut out {
        report.stacks.retain(|(_, frames)| !frames.is_empty());
    }
    out.retain(|report| !report.is_leak_of_the_runtime());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASAN: &str = "=================================================================
==2899435==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7bf5cbbe0018 at pc 0x56049212cb15 bp 0x7fff6f1117b0 sp 0x7fff6f110f68
WRITE of size 25 at 0x7bf5cbbe0018 thread T0
    #0 0x56049212cb14 in strcpy /llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp:642:5
    #1 0x56049218c4e1 in copy_label /home/u/demo/util.c:39:5
    #2 0x560492189c24 in main /home/u/demo/main.c:91:16
    #3 0x7fd5cca27780  (/usr/lib/libc.so.6+0x27780) (BuildId: 6961407ef2e7877eabf5ed8c5a39aea9de7194c1)
    #4 0x560492099344 in _start (/home/u/demo/demo+0x2f344) (BuildId: 0478863db28c2dda0a385beaed2fdd2a90bb3c44)

0x7bf5cbbe0018 is located 0 bytes after 8-byte region [0x7bf5cbbe0010,0x7bf5cbbe0018)
allocated by thread T0 here:
    #0 0x5604921479c4 in malloc /llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:109:3
    #1 0x56049218c4c9 in copy_label /home/u/demo/util.c:38:17

SUMMARY: AddressSanitizer: heap-buffer-overflow /home/u/demo/util.c:39:5 in copy_label
Shadow bytes around the buggy address:
  0x7bf5cbbdfd80: 00 00 00 00
==2899435==ABORTING
";

    #[test]
    fn asan_report() {
        let reports = parse_reports(ASAN);
        assert_eq!(reports.len(), 1);
        let r = &reports[0];
        assert_eq!((r.facet.as_str(), r.rule.as_str()), ("asan", "heap-buffer-overflow"));
        let roles: Vec<&str> = r.stacks.iter().map(|(role, _)| role.as_str()).collect();
        assert_eq!(roles, ["access", "allocated"]);
        assert_eq!(r.stacks[0].1.len(), 5);
        let p = r.primary().unwrap();
        assert_eq!(p.function.as_deref(), Some("copy_label"));
        assert_eq!((p.file.as_deref(), p.line, p.col), (Some("/home/u/demo/util.c"), Some(39), Some(5)));
        assert!(r.message.contains("WRITE of size 25"));
        assert!(r.message.contains("is located 0 bytes after 8-byte region"));
        let libc = &r.stacks[0].1[3];
        assert_eq!((libc.function.as_deref(), libc.module.as_deref()), (None, Some("/usr/lib/libc.so.6")));
        let start = &r.stacks[0].1[4];
        assert_eq!(start.function.as_deref(), Some("_start"));
        let finding = reports[0].clone().into_finding(Some(2), Some(7));
        assert_eq!(finding.function.as_deref(), Some("copy_label"));
        assert_eq!(finding.frames.len(), 7);
    }

    #[test]
    fn ubsan_reports_take_rule_from_summary() {
        let text = "util.c:31:25: runtime error: shift exponent 40 is too large for 32-bit type 'int'
    #0 0x562180af24a2 in clamp_shift /home/u/demo/util.c:31:25
    #1 0x562180aefe75 in main /home/u/demo/main.c:93:16

SUMMARY: UndefinedBehaviorSanitizer: invalid-shift-exponent util.c:31:25
util.c:32:20: runtime error: signed integer overflow: 768 + 2147483600 cannot be represented in type 'int'
    #0 0x562180af2488 in clamp_shift /home/u/demo/util.c:32:20

SUMMARY: UndefinedBehaviorSanitizer: signed-integer-overflow util.c:32:20
";
        let reports = parse_reports(text);
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0].rule, "invalid-shift-exponent");
        assert_eq!(reports[1].rule, "signed-integer-overflow");
        assert_eq!(reports[1].primary().unwrap().line, Some(32));
        assert_eq!(reports[0].stacks[0].0, "access");
    }

    #[test]
    fn tsan_report() {
        let text = "==================
WARNING: ThreadSanitizer: data race (pid=2899446)
  Write of size 4 at 0x559ae9ff1798 by main thread:
    #0 main /tmp/race.c:5:103 (race+0xe8093)

  Previous write of size 4 at 0x559ae9ff1798 by thread T1:
    #0 worker /tmp/race.c:4:72 (race+0xe8106)

  Location is global 'counter' of size 4 at 0x559ae9ff1798 (race+0x149f798)

  Thread T1 (tid=2899449, finished) created by main thread at:
    #0 pthread_create /llvm-project/compiler-rt/lib/tsan/rtl/tsan_interceptors_posix.cpp:1082:3 (race+0x652ca)
    #1 main /tmp/race.c:5:31 (race+0xe8079)

SUMMARY: ThreadSanitizer: data race /tmp/race.c:5:103 in main
==================
ThreadSanitizer: reported 1 warnings
";
        let reports = parse_reports(text);
        assert_eq!(reports.len(), 1);
        let r = &reports[0];
        assert_eq!((r.facet.as_str(), r.rule.as_str()), ("tsan", "data-race"));
        let roles: Vec<&str> = r.stacks.iter().map(|(role, _)| role.as_str()).collect();
        assert_eq!(roles, ["access", "previous", "thread-created"]);
        assert_eq!(r.stacks[1].1[0].function.as_deref(), Some("worker"));
        assert_eq!(r.stacks[1].1[0].module.as_deref(), Some("race"));
        assert!(r.message.contains("global 'counter'"));
    }

    #[test]
    fn leak_report() {
        let text = "=================================================================
==713966==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 15 byte(s) in 3 object(s) allocated from:
    #0 0x55a2b28319b4 in malloc /llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x55a2b2873607 in dup_label /home/u/demo/leak.c:5:50
    #2 0x55a2b2873687 in lose /home/u/demo/leak.c:6:66
    #3 0x55a2b28736cf in main /home/u/demo/leak.c:9:5

Indirect leak of 100 byte(s) in 1 object(s) allocated from:
    #0 0x55a2b28319b4 in malloc /llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x55a2b28736e6 in main /home/u/demo/leak.c:11:24

SUMMARY: AddressSanitizer: 115 byte(s) leaked in 4 allocation(s).
";
        let reports = parse_reports(text);
        assert_eq!(reports.len(), 2);
        let r = &reports[0];
        assert_eq!((r.facet.as_str(), r.rule.as_str()), ("leak", "memory-leak"));
        assert_eq!(r.message, "15 bytes in 3 objects allocated here were never freed");
        assert_eq!(r.stacks.len(), 1);
        assert_eq!((r.stacks[0].0.as_str(), r.stacks[0].1.len()), ("allocated", 4));
        // The place to look is the caller of the allocator, not the allocator.
        let p = r.primary().unwrap();
        assert_eq!((p.function.as_deref(), p.line), (Some("dup_label"), Some(5)));
        let r = &reports[1];
        assert_eq!(r.rule, "indirect-leak");
        assert_eq!(r.message, "100 bytes in 1 object allocated here was never freed; only leaked memory still pointed to it");
        assert_eq!(r.primary().unwrap().function.as_deref(), Some("main"));
        // A leak is a warning, and the same leak is the same finding however much leaked.
        let f = reports[0].clone().into_finding(None, None);
        assert_eq!((f.severity.as_str(), f.function.as_deref(), f.line), ("warning", Some("dup_label"), Some(5)));
    }

    #[test]
    fn what_the_runtime_keeps_for_itself_is_not_a_leak_of_the_program() {
        // After a report about a C++ type, the runtime has had its name demangled.
        let text = "==1==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 12 byte(s) in 6 object(s) allocated from:
    #0 0x555555631e11 in realloc /llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:82:3
    #1 0x7ffff7cb82ab  (/usr/lib/libstdc++.so.6+0xb82ab)
    #2 0x7ffff7cc544f in __cxa_demangle (/usr/lib/libstdc++.so.6+0xc544f)
    #3 0x555555664604 in DemangleCXXABI /llvm-project/compiler-rt/lib/sanitizer_common/sanitizer_symbolizer_posix_libcdep.cpp:58:20
    #4 0x555555664604 in __sanitizer::Symbolizer::PlatformDemangle(char const*) /llvm-project/compiler-rt/lib/sanitizer_common/sanitizer_symbolizer_posix_libcdep.cpp:431:10

Direct leak of 8 byte(s) in 1 object(s) allocated from:
    #0 0x5555556319b4 in malloc /llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:67:3
    #1 0x7ffff7a91e2a in strdup (/usr/lib/libc.so.6+0x91e2a)
    #2 0x555555673f3f in keep_name /home/u/p/names.cc:9:12

SUMMARY: AddressSanitizer: 20 byte(s) leaked in 7 allocation(s).
";
        let reports = parse_reports(text);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].primary().unwrap().function.as_deref(), Some("keep_name"));
        // Without function names the file still says whose memory it is.
        let text = "Direct leak of 12 byte(s) in 6 object(s) allocated from:
    #0 0x555555631e11  (/p/prog+0xdde11)
    #1 0x555555664604  /llvm-project/compiler-rt/lib/sanitizer_common/sanitizer_symbolizer_posix_libcdep.cpp:431:10
";
        assert!(parse_reports(text).is_empty());
    }

    #[test]
    fn frames_with_spaces_in_function_names() {
        let f = parse_frame("    #2 0x55 in std::vector<int, std::allocator<int> >::push_back(int const&) /src/a.cpp:10:3").unwrap();
        assert_eq!(f.function.as_deref(), Some("std::vector<int, std::allocator<int> >::push_back(int const&)"));
        assert_eq!((f.line, f.col), (Some(10), Some(3)));
        let f = parse_frame("#1 0x7f00  (/lib/x.so+0x10)").unwrap();
        assert_eq!((f.function, f.module.as_deref(), f.addr), (None, Some("/lib/x.so"), Some(0x7f00)));
        let f = parse_frame("#4 0x7f in __libc_start_call_main libc-start.c (/lib/libc.so.6+0x2bfdc)").unwrap();
        assert_eq!((f.function.as_deref(), f.file.as_deref(), f.line), (Some("__libc_start_call_main"), Some("libc-start.c"), None));
        assert!(parse_frame("not a frame").is_none());
    }
}
