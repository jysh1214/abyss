//! The code panes of a function: source lines with profile and finding gutters, annotated
//! disassembly, pseudo-C. This is the same glue as `abyss dis` / `abyss dec` in
//! `abyss-cli/src/code.rs`, producing pane lines instead of printed text. The analysis
//! itself is `abyss-decomp`'s; nothing here interprets machine code.

use crate::lists::Short;
use crate::pane::{plain, span, Action, Line, Span};
use crate::queries;
use crate::text;
use crate::theme::S;
use abyss_db::views::{self, BinaryRef, FunctionRef, Scope};
use abyss_db::Db;
use abyss_decomp::InsnKind;
use abyss_elf::{DebugInfo, Image, ImageContext};
use anyhow::Result;
use std::cell::Cell as StdCell;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

/// Functions larger than this are disassembled only up to this many bytes (and say so).
const MAX_CODE_BYTES: usize = 256 << 10;
/// Source files are shown up to this many lines (and say so).
const MAX_SOURCE_LINES: usize = 200_000;
/// Files larger than this are not read at all (a path in the report is not proof of a
/// source file).
const MAX_FILE_BYTES: u64 = 64 << 20;

/// Read a file the report names, refusing anything that is not a regular file of sane
/// size: a FIFO or a device would block the UI forever.
fn read_regular(path: &str) -> Result<Vec<u8>, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("{} MiB is too large to show", meta.len() >> 20));
    }
    std::fs::read(path).map_err(|e| e.to_string())
}

/// Read a source file the report names, from wherever it is on this machine: its
/// recorded path, its place in a project that has moved, or the copy kept with the report.
fn read_source(short: &Short, file: &str) -> Result<Vec<u8>, String> {
    match short.source(file) {
        Some(path) => read_regular(&path),
        None => Err("it is not on this machine, and the report directory holds no copy of it".to_string()),
    }
}

// ------------------------------------------------------------------------ guarded calls

thread_local! {
    static GUARD_DEPTH: StdCell<u32> = const { StdCell::new(0) };
}

/// True while a [`guarded`] call is running on this thread; the panic hook stays quiet.
pub fn in_guard() -> bool {
    GUARD_DEPTH.with(|d| d.get() > 0)
}

/// Run code from the ELF reader or the decompiler, turning a panic into an error text.
/// Those crates promise not to panic, but a malformed binary must never take the UI (and
/// the user's terminal state) down with it.
pub fn guarded<T>(what: &str, f: impl FnOnce() -> T) -> Result<T, String> {
    GUARD_DEPTH.with(|d| d.set(d.get() + 1));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    GUARD_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    result.map_err(|payload| {
        let why = payload
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "unknown panic".to_string());
        format!("{what} failed unexpectedly: {why}")
    })
}

// --------------------------------------------------------------------------- image cache

pub struct Loaded {
    pub image: Image,
    /// Parsed lazily: only pseudo-C needs it, and it is the expensive part.
    debug: Option<Option<DebugInfo>>,
}

impl Loaded {
    pub fn debug(&mut self) -> Option<&DebugInfo> {
        if self.debug.is_none() {
            let parsed = if self.image.has_dwarf {
                guarded("reading debug info", || self.image.debug().ok()).ok().flatten()
            } else {
                None
            };
            self.debug = Some(parsed);
        }
        self.debug.as_ref().and_then(|d| d.as_ref())
    }

    /// Both halves at once (the decompiler context borrows the image and the debug info).
    pub fn parts(&mut self) -> (&Image, Option<&DebugInfo>) {
        self.debug();
        (&self.image, self.debug.as_ref().and_then(|d| d.as_ref()))
    }
}

struct Slot {
    path: String,
    build_id: String,
    stamp: Option<(u64, std::time::SystemTime)>,
    loaded: Result<Loaded, String>,
}

/// The most recently used binary, loaded once and reused while its file is unchanged.
#[derive(Default)]
pub struct ImageCache {
    slot: Option<Slot>,
}

fn file_stamp(path: &str) -> Option<(u64, std::time::SystemTime)> {
    let m = std::fs::metadata(path).ok()?;
    // Only regular files: reading a FIFO or a device named in the report would hang.
    if !m.is_file() {
        return None;
    }
    Some((m.len(), m.modified().ok()?))
}

impl ImageCache {
    /// The ELF image for a binary of the report, or why it cannot be used: the file is
    /// gone, unreadable, or is no longer the build that was indexed.
    pub fn get(&mut self, binary: &BinaryRef, short: &Short) -> Result<&mut Loaded, String> {
        // The file may be at its recorded path, at its place in a project that has
        // moved, or a copy kept in the report directory; the first that is there is the
        // one whose change is watched for.
        let candidates = short.binary(&binary.path, &binary.build_id);
        let stamp = candidates.first().and_then(|file| file_stamp(file));
        let fresh = self
            .slot
            .as_ref()
            .is_some_and(|s| s.path == binary.path && s.build_id == binary.build_id && s.stamp == stamp);
        if !fresh {
            let shown = short.path(&binary.path);
            let mut loaded = Err(if short.moved() {
                format!("{shown} is not on this machine, and the report directory holds no copy of it")
            } else {
                format!("{shown} is missing (deleted or moved since it was indexed); run `abyss build` again")
            });
            for file in &candidates {
                match guarded("loading the binary", || Image::load(Path::new(file))) {
                    Err(e) => loaded = Err(e),
                    Ok(Err(e)) => loaded = Err(format!("{e:#}")),
                    Ok(Ok(image)) if image.build_id != binary.build_id => {
                        loaded = Err(format!(
                            "{shown} changed since it was indexed (build id differs); run `abyss build` or `abyss index` again"
                        ));
                    }
                    Ok(Ok(image)) => {
                        loaded = Ok(Loaded { image, debug: None });
                        break;
                    }
                }
            }
            self.slot = Some(Slot { path: binary.path.clone(), build_id: binary.build_id.clone(), stamp, loaded });
        }
        match self.slot.as_mut() {
            Some(slot) => slot.loaded.as_mut().map_err(|e| e.clone()),
            None => Err("binary not loaded".to_string()),
        }
    }
}

// --------------------------------------------------------------------------- highlighting

const KEYWORDS: &[&str] = &[
    "auto", "bool", "break", "case", "catch", "char", "class", "const", "constexpr", "continue", "default", "delete", "do",
    "double", "else", "enum", "extern", "false", "float", "for", "goto", "if", "inline", "int", "long", "namespace", "new",
    "nullptr", "private", "protected", "public", "register", "restrict", "return", "short", "signed", "sizeof", "static",
    "struct", "switch", "template", "this", "throw", "true", "try", "typedef", "typename", "union", "unsigned", "using",
    "virtual", "void", "volatile", "while",
];

/// Minimal C/C++ colouring for one line: comments dim, keywords bold. `in_comment` carries
/// the `/* ... */` state from line to line.
pub fn highlight_c(line: &str, in_comment: &mut bool) -> Vec<Span> {
    let mut out: Vec<Span> = Vec::new();
    let mut push = |text: &str, style: S| {
        if text.is_empty() {
            return;
        }
        match out.last_mut() {
            Some(last) if last.style == style => last.text.push_str(text),
            _ => out.push(span(text, style)),
        }
    };
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < line.len() {
        if *in_comment {
            match line[i..].find("*/") {
                Some(end) => {
                    push(&line[i..i + end + 2], S::Dim);
                    i += end + 2;
                    *in_comment = false;
                }
                None => {
                    push(&line[i..], S::Dim);
                    i = line.len();
                }
            }
            continue;
        }
        let rest = &line[i..];
        if rest.starts_with("//") {
            push(rest, S::Dim);
            break;
        }
        if rest.starts_with("/*") {
            *in_comment = true;
            push("/*", S::Dim);
            i += 2;
            continue;
        }
        let c = bytes[i];
        if c == b'"' || c == b'\'' {
            // Skip a literal so comment markers inside it are not taken for comments.
            let mut j = i + 1;
            while j < line.len() && bytes[j] != c {
                j += if bytes[j] == b'\\' { 2 } else { 1 };
            }
            let mut end = (j + 1).min(line.len());
            while !line.is_char_boundary(end) {
                end += 1;
            }
            push(&line[i..end], S::Plain);
            i = end;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let mut j = i;
            while j < line.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let word = &line[i..j];
            push(word, if KEYWORDS.contains(&word) { S::Bold } else { S::Plain });
            i = j;
            continue;
        }
        let mut j = i + 1;
        while !line.is_char_boundary(j) {
            j += 1;
        }
        push(&line[i..j], S::Plain);
        i = j;
    }
    out
}

fn message_lines(lines: &[(&str, S)]) -> Vec<Line> {
    lines.iter().map(|(t, s)| Line::styled(format!(" {t}"), *s)).collect()
}

// --------------------------------------------------------------------------------- source

/// A finding or remark attached to a source line, shown when the cursor is on it.
#[derive(Debug, Clone)]
pub struct Note {
    pub style: S,
    pub mark: char,
    pub text: String,
    pub action: Option<Action>,
}

#[derive(Default)]
pub struct SourceData {
    pub lines: Vec<Line>,
    pub notes: HashMap<i64, Vec<Note>>,
    /// `file:first-last` for the pane title.
    pub title: String,
}

pub struct CodeCtx<'a> {
    pub db: &'a Db,
    pub scope: &'a Scope,
    pub short: &'a Short,
}

/// Source lines of `function` (or, without one, all of `file`), with a gutter of profile
/// samples per line and markers for findings (`!`) and missed optimizations (`m`).
pub fn build_source(
    ctx: &CodeCtx,
    function: Option<&FunctionRef>,
    file: Option<&str>,
    range_hint: Option<(i64, i64)>,
    prof_run: Option<i64>,
) -> Result<SourceData> {
    let mut data = SourceData::default();
    let Some(file) = function.and_then(|f| f.file.as_deref()).or(file) else {
        data.title = "no source".to_string();
        data.lines = message_lines(&[
            ("no source location is recorded for this function", S::Warning),
            ("", S::Plain),
            ("The binary has no debug info for it (library code, or built without -g).", S::Dim),
            ("Disassembly and pseudo-C still work.", S::Dim),
        ]);
        return Ok(data);
    };
    let shown_file = ctx.short.path(file);
    data.title = shown_file.clone();
    let body = match read_source(ctx.short, file) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => {
            data.lines = vec![
                Line::styled(format!(" cannot read {shown_file}: {e}"), S::Warning),
                Line::default(),
                Line::styled(" The report still has the facts for its lines; only the text is unavailable.", S::Dim),
            ];
            return Ok(data);
        }
    };
    let all: Vec<&str> = body.lines().collect();
    let total = all.len() as i64;

    // Machine code per source line, from the line table rows of the function.
    let mut ranges: HashMap<i64, Vec<(u64, u64)>> = HashMap::new();
    let mut span_lines: Option<(i64, i64)> = None;
    if let Some(f) = function {
        let end = f.addr.saturating_add(f.size);
        for r in queries::function_lines(f.binary_id, f.addr, f.size).page(ctx.db, 100_000, 0)?.rows {
            if r[2].as_str() != Some(file) {
                continue;
            }
            let (lo, hi) = (r[0].as_i64().unwrap_or(0) as u64, (r[1].as_i64().unwrap_or(0) as u64).min(end));
            let line = r[3].as_i64().unwrap_or(0);
            if line <= 0 {
                continue;
            }
            ranges.entry(line).or_default().push((lo, hi));
            span_lines = Some(match span_lines {
                Some((a, b)) => (a.min(line), b.max(line)),
                None => (line, line),
            });
        }
    }

    // Which lines to show: what the compiler recorded for the function, else the lines its
    // machine code came from, else the whole file.
    let (first, last) = match (function, range_hint, span_lines) {
        (Some(_), Some((a, b)), _) if a >= 1 && b >= a => (a, b),
        (Some(f), _, Some((a, b))) => (f.line.filter(|l| *l >= 1).map_or(a, |l| l.min(a)), b),
        (Some(f), _, None) => {
            let l = f.line.unwrap_or(1).max(1);
            (l, l.saturating_add(40))
        }
        (None, _, _) => (1, total.max(1)),
    };
    if function.is_none() && total == 0 {
        data.lines = vec![Line::styled(format!(" {shown_file} is empty"), S::Dim)];
        return Ok(data);
    }
    if first > total {
        data.lines = vec![
            Line::styled(format!(" {shown_file} has {total} lines, but this code was recorded at line {first}"), S::Warning),
            Line::default(),
            Line::styled(" The file changed since the build; run `abyss build` again.", S::Dim),
        ];
        return Ok(data);
    }
    let last = last.min(total).min(first.saturating_add(MAX_SOURCE_LINES as i64 - 1));
    data.title = if function.is_some() { format!("{shown_file}:{first}-{last}") } else { shown_file.clone() };

    // Profile samples per line.
    let mut samples: HashMap<i64, i64> = HashMap::new();
    let mut sample_total = 0i64;
    if let (Some(run), Some(f)) = (prof_run, function) {
        for r in views::prof_lines(run, f.id).page(ctx.db, 10_000, 0)?.rows {
            let n = r[1].as_i64().unwrap_or(0);
            sample_total += n;
            if r[3].as_str() == Some(file) {
                if let Some(line) = r[0].as_i64() {
                    *samples.entry(line).or_default() += n;
                }
            }
        }
    }
    let sample_max = samples.values().copied().max().unwrap_or(0);

    // Findings located in this file (any variant of the revision) and missed optimizations
    // of this function.
    let findings = views::findings(ctx.scope, None, None, Some(file), None).page(ctx.db, 1000, 0)?;
    for r in &findings.rows {
        let loc = r.get(7).map(|c| c.show()).unwrap_or_default();
        let Some((path, line)) = text::split_loc(&loc) else { continue };
        if path != file {
            continue;
        }
        let id = r[0].as_i64().unwrap_or(0);
        let error = r[3].as_str() == Some("error");
        data.notes.entry(line).or_default().push(Note {
            style: if error { S::Error } else { S::Warning },
            mark: '!',
            text: format!("finding {id}  {} {}: {}", r[1].show(), r[2].show(), text::flat(&ctx.short.path(&r[8].show()))),
            action: Some(Action::Finding(id)),
        });
    }
    if let Some(f) = function {
        let remarks = views::remarks(ctx.scope, Some(&f.name), Some("missed"), None).page(ctx.db, 1000, 0)?;
        for r in &remarks.rows {
            let loc = r.get(4).map(|c| c.show()).unwrap_or_default();
            let Some((path, line)) = text::split_loc(&loc) else { continue };
            if path != file {
                continue;
            }
            data.notes.entry(line).or_default().push(Note {
                style: S::Warning,
                mark: 'm',
                text: format!("missed  {}: {}", r[1].show(), text::flat(&r[5].show())),
                action: None,
            });
        }
    }

    // The info line, then the text.
    let mut info = if function.is_some() {
        format!(" {} lines", last - first + 1)
    } else {
        format!(" {total} lines")
    };
    if function.is_some() {
        match prof_run {
            Some(run) if sample_total > 0 => info.push_str(&format!(" · samples: profile run {run} ({sample_total} here)")),
            Some(run) => info.push_str(&format!(" · profile run {run}: no samples here")),
            None => info.push_str(&format!(" · no profile recorded for {}", ctx.scope.variant)),
        }
    }
    data.lines.push(Line::styled(info, S::Dim));
    if let Ok(Some(built)) = queries::variant_built_at(ctx.db, ctx.scope.variant_id) {
        let modified = std::fs::metadata(file).ok().and_then(|m| m.modified().ok());
        let newer = modified
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .is_some_and(|d| d.as_secs() as i64 > built + 1);
        if newer {
            data.lines.push(Line::styled(
                format!(" {shown_file} was edited after {} was built: line numbers may be off until the next build", ctx.scope.variant),
                S::Warning,
            ));
        }
    }
    if (last as usize) < all.len() && last - first + 1 >= MAX_SOURCE_LINES as i64 {
        data.lines.push(Line::styled(format!(" showing the first {MAX_SOURCE_LINES} lines only"), S::Warning));
    }

    let number_width = last.to_string().len();
    let with_samples = sample_total > 0;
    let mut in_comment = false;
    for (idx, raw) in all.iter().enumerate() {
        let n = idx as i64 + 1;
        if n > last {
            break;
        }
        let cleaned = text::clean(raw, 4);
        let spans = highlight_c(&cleaned, &mut in_comment);
        if n < first {
            continue;
        }
        let mut gutter: Vec<Span> = Vec::new();
        if with_samples {
            let count = samples.get(&n).copied().unwrap_or(0);
            let style = if count * 2 >= sample_max { S::Hotter } else { S::Hot };
            gutter.push(span(if count > 0 { format!("{count:>6} ") } else { " ".repeat(7) }, style));
        }
        let notes = data.notes.get(&n);
        let finding = notes.and_then(|ns| ns.iter().find(|x| x.mark == '!'));
        let missed = notes.is_some_and(|ns| ns.iter().any(|x| x.mark == 'm'));
        let worst = notes.and_then(|ns| ns.iter().filter(|x| x.mark == '!').map(|x| x.style).find(|s| *s == S::Error));
        gutter.push(span(if finding.is_some() { "!" } else { " " }, worst.unwrap_or(S::Warning)));
        gutter.push(span(if missed { "m" } else { " " }, S::Warning));
        gutter.push(span(format!(" {n:>number_width$} │ "), S::Dim));
        data.lines.push(Line {
            gutter,
            text: spans,
            action: finding.and_then(|x| x.action.clone()),
            ranges: crate::pane::normalize_ranges(ranges.remove(&n).unwrap_or_default()),
            source_line: Some(n),
        });
    }
    Ok(data)
}

// ---------------------------------------------------------------------------- disassembly

fn name_for(image: &Image, addr: u64) -> Option<String> {
    if let Some(n) = image.plt.get(&addr) {
        return Some(format!("{n}@plt"));
    }
    let f = image.function_containing(addr)?;
    let name = abyss_elf::demangle(&f.name);
    Some(if f.addr == addr { name } else { format!("{name}+{:#x}", addr - f.addr) })
}

/// The content of a machine-code pane that cannot be shown, wrapped to the pane.
pub fn unavailable(what: &str, why: &str, width: usize) -> Vec<Line> {
    let room = width.saturating_sub(3).max(20);
    let mut lines = vec![Line::styled(format!(" {what} unavailable"), S::Warning), Line::default()];
    for part in text::wrap(&text::flat(why), room) {
        lines.push(Line::styled(format!(" {part}"), S::Plain));
    }
    lines.push(Line::default());
    for part in text::wrap("Everything that comes from the report (facts, source, findings) still works.", room) {
        lines.push(Line::styled(format!(" {part}"), S::Dim));
    }
    lines
}

/// Annotated disassembly, like `abyss dis`: a `; file:line  text` row where the source line
/// changes, `; inlined:` rows around inlined code, self samples per instruction when a
/// profile exists, and the names of call and jump targets.
pub fn build_disasm(ctx: &CodeCtx, f: &FunctionRef, image: &Image, prof_run: Option<i64>, width: usize) -> Result<Vec<Line>> {
    if f.size == 0 {
        return Ok(message_lines(&[("this function has no code in the binary (size 0)", S::Warning)]));
    }
    let wanted = (f.size as usize).min(MAX_CODE_BYTES);
    let Some(code) = image.read(f.addr, wanted) else {
        return Ok(unavailable(
            "disassembly",
            &format!("the bytes of {} are not in the file (no file-backed section covers {:#x})", f.display, f.addr),
            width,
        ));
    };
    let arch = image.arch;
    let insns = guarded("the disassembler", || abyss_decomp::disassemble(arch, code, f.addr)).map_err(anyhow::Error::msg)?;
    let end = f.addr.saturating_add(f.size);

    let mut line_at: HashMap<u64, (String, i64)> = HashMap::new();
    for r in queries::function_lines(f.binary_id, f.addr, f.size).page(ctx.db, 200_000, 0)?.rows {
        line_at.insert(r[0].as_i64().unwrap_or(0) as u64, (r[2].show(), r[3].as_i64().unwrap_or(0)));
    }
    let inlined = queries::function_inline_sites(f.id).page(ctx.db, 50_000, 0)?;
    let sites: Vec<(u64, u64, String)> = inlined
        .rows
        .iter()
        .map(|r| (r[0].as_i64().unwrap_or(0) as u64, r[1].as_i64().unwrap_or(0) as u64, r[2].show()))
        .collect();
    let mut samples: BTreeMap<u64, i64> = BTreeMap::new();
    let mut sample_total = 0i64;
    if let Some(run) = prof_run {
        for r in views::prof_addrs(run, f.id).page(ctx.db, 200_000, 0)?.rows {
            let n = r[1].as_i64().unwrap_or(0);
            *samples.entry(r[0].as_i64().unwrap_or(0) as u64).or_default() += n;
            sample_total += n;
        }
    }
    // A sample's address is attributed to the instruction that contains it.
    let per_insn: Vec<i64> = insns
        .iter()
        .map(|i| samples.range(i.addr..i.addr.saturating_add((i.len as u64).max(1))).map(|(_, n)| *n).sum())
        .collect();
    let sample_max = per_insn.iter().copied().max().unwrap_or(0);

    let mut lines = Vec::with_capacity(insns.len() + insns.len() / 3 + 4);
    let mut info = format!(" {} instructions", insns.len());
    match prof_run {
        Some(run) if sample_total > 0 => info.push_str(&format!(" · samples: profile run {run} ({sample_total} here)")),
        Some(run) => info.push_str(&format!(" · profile run {run}: no samples here")),
        None => info.push_str(&format!(" · no profile recorded for {}", ctx.scope.variant)),
    }
    lines.push(Line::styled(info, S::Dim));
    if (f.size as usize) > wanted {
        lines.push(Line::styled(
            format!(" showing the first {wanted} of {} bytes; this function is too large to list whole", f.size),
            S::Warning,
        ));
    }

    let with_samples = sample_total > 0;
    let addr_width = format!("{:#x}", end).len();
    let blank_gutter = " ".repeat(if with_samples { 7 } else { 0 });
    let mut sources: HashMap<String, Option<Vec<String>>> = HashMap::new();
    let mut last_line: Option<(String, i64)> = None;
    let mut last_inline = String::new();
    for (insn, count) in insns.iter().zip(per_insn.iter().copied()) {
        if let Some((file, line)) = line_at.get(&insn.addr) {
            if last_line.as_ref() != Some(&(file.clone(), *line)) {
                let src = sources
                    .entry(file.clone())
                    .or_insert_with(|| {
                        let bytes = read_source(ctx.short, file).ok()?;
                        Some(String::from_utf8_lossy(&bytes).lines().map(|l| l.to_string()).collect())
                    })
                    .as_ref()
                    .and_then(|l| l.get((*line - 1).max(0) as usize))
                    .map(|l| text::clean(l.trim(), 4))
                    .unwrap_or_default();
                lines.push(Line {
                    gutter: vec![plain(blank_gutter.clone())],
                    text: vec![span(format!("; {}:{line}", ctx.short.path(file)), S::Accent), plain("  "), span(src, S::Bold)],
                    action: Some(Action::Location { function: Some(f.name.clone()), file: Some(file.clone()), line: Some(*line) }),
                    ..Line::default()
                });
                last_line = Some((file.clone(), *line));
            }
        }
        let chain: Vec<&str> =
            sites.iter().filter(|(lo, hi, _)| insn.addr >= *lo && insn.addr < *hi).map(|(_, _, callee)| callee.as_str()).collect();
        let chain = chain.join(" > ");
        if chain != last_inline {
            let note = if chain.is_empty() { "; end of inlined code".to_string() } else { format!("; inlined: {chain}") };
            lines.push(Line { gutter: vec![plain(blank_gutter.clone())], text: vec![span(note, S::Accent)], ..Line::default() });
            last_inline = chain;
        }

        let mut gutter: Vec<Span> = Vec::new();
        if with_samples {
            let style = if count * 2 >= sample_max { S::Hotter } else { S::Hot };
            gutter.push(span(if count > 0 { format!("{count:>6} ") } else { " ".repeat(7) }, style));
        }
        gutter.push(span(format!("{:>addr_width$}  ", format!("{:#x}", insn.addr)), S::Dim));
        let cleaned = text::clean(&insn.text, 8);
        let (mnemonic, operands) = match cleaned.split_once(' ') {
            Some((m, rest)) => (m.to_string(), format!(" {rest}")),
            None => (cleaned.clone(), String::new()),
        };
        let mnemonic_style = match insn.kind {
            InsnKind::Call | InsnKind::IndirectCall => S::AccentBold,
            InsnKind::Jump | InsnKind::CondJump | InsnKind::IndirectJump | InsnKind::Ret => S::Bold,
            InsnKind::Trap | InsnKind::Invalid => S::Warning,
            InsnKind::Other => S::Plain,
        };
        let mut text_spans = vec![span(mnemonic, mnemonic_style), plain(operands)];
        let mut action = None;
        if let Some(target) = insn.target {
            let inside = target >= f.addr && target < end;
            if !inside || insn.kind == InsnKind::Call {
                let name = name_for(image, target);
                if let Some(n) = &name {
                    text_spans.push(span(format!("  <{n}>"), S::Accent));
                }
                action = Some(Action::Function {
                    spec: format!("{target:#x}"),
                    label: name.unwrap_or_else(|| format!("{target:#x}")),
                    variant: None,
                    profile: None,
                });
            } else {
                action = Some(Action::Address(target));
            }
        }
        lines.push(Line {
            gutter,
            text: text_spans,
            action,
            ranges: vec![(insn.addr, insn.addr.saturating_add((insn.len as u64).max(1)))],
            source_line: None,
        });
    }
    Ok(lines)
}

// ------------------------------------------------------------------------------- pseudo-C

/// Pseudo-C from `abyss_decomp::decompile`, with its warnings first. Returns the lines and
/// the number of warnings. Whatever the decompiler returns is shown as it is.
pub fn build_pseudo(f: &FunctionRef, loaded: &mut Loaded, width: usize) -> (Vec<Line>, usize) {
    if f.size == 0 {
        return (message_lines(&[("this function has no code in the binary (size 0)", S::Warning)]), 0);
    }
    let (image, debug) = loaded.parts();
    let Some(code) = image.read(f.addr, f.size as usize) else {
        return (unavailable("pseudo-C", &format!("the bytes of {} are not in the file", f.display), width), 0);
    };
    let info = debug.and_then(|d| d.function_at(f.addr));
    let empty_types = abyss_decomp::TypeTable::default();
    let types = debug.map(|d| &d.types).unwrap_or(&empty_types);
    let image_ctx = ImageContext { image, debug };
    let opts = abyss_decomp::Options::default();
    let arch = image.arch;
    let result = guarded("the decompiler", || {
        abyss_decomp::decompile(arch, code, f.addr, info.and_then(|x| x.known_info()), types, &image_ctx, &opts)
    });
    let result = match result {
        Ok(r) => r,
        Err(e) => return (unavailable("pseudo-C", &e, width), 0),
    };

    let mut lines = Vec::new();
    let mut head = format!(" {} instructions · {} blocks", result.stats.insns, result.stats.blocks);
    if result.stats.gotos > 0 {
        head.push_str(&format!(" · {} gotos", result.stats.gotos));
    }
    if result.stats.unlifted > 0 {
        head.push_str(&format!(" · {} instructions not lifted", result.stats.unlifted));
    }
    head.push_str(if info.is_none() { " · no debug info (names are synthesized)" } else { " · names and types from debug info" });
    lines.push(Line::styled(head, S::Dim));
    // Warnings say what the text below gets wrong; they are wrapped, never cut.
    let room = width.saturating_sub(12).max(20);
    for w in &result.warnings {
        for (i, part) in text::wrap(&text::flat(w), room).into_iter().enumerate() {
            let head = if i == 0 { " warning: " } else { "          " };
            lines.push(Line::new(vec![span(head, S::Warning), span(part, S::Warning)]));
        }
    }
    let offset = lines.len();
    if result.text.trim().is_empty() {
        lines.push(Line::styled(" the decompiler returned no text for this function", S::Warning));
        return (lines, result.warnings.len());
    }
    let mut in_comment = false;
    for raw in result.text.lines() {
        let cleaned = text::clean(raw, 4);
        lines.push(Line { text: highlight_c(&cleaned, &mut in_comment), ..Line::default() });
    }
    for map in &result.lines {
        if let Some(line) = lines.get_mut(offset + map.line as usize) {
            line.ranges = crate::pane::normalize_ranges(map.addrs.iter().map(|a| (*a, a.saturating_add(1))).collect());
        }
    }
    (lines, result.warnings.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(spans: &[Span]) -> Vec<(String, S)> {
        spans.iter().map(|s| (s.text.clone(), s.style)).collect()
    }

    #[test]
    fn highlighting_handles_comments_strings_and_unicode() {
        let mut c = false;
        assert_eq!(
            flat(&highlight_c("if (x) return 1; // done", &mut c)),
            [("if".into(), S::Bold), (" (x) ".into(), S::Plain), ("return".into(), S::Bold), (" 1; ".into(), S::Plain), ("// done".into(), S::Dim)]
        );
        assert_eq!(flat(&highlight_c("a /* b", &mut c)), [("a ".into(), S::Plain), ("/* b".into(), S::Dim)]);
        assert!(c);
        assert_eq!(flat(&highlight_c("c */ int", &mut c)), [("c */".into(), S::Dim), (" ".into(), S::Plain), ("int".into(), S::Bold)]);
        assert!(!c);
        let s = highlight_c(r#"puts("// not a comment \" still"); // 註解"#, &mut c);
        assert_eq!(s.last().unwrap(), &span("// 註解", S::Dim));
        assert_eq!(s.iter().map(|x| x.text.as_str()).collect::<String>(), r#"puts("// not a comment \" still"); // 註解"#);
        // Unterminated literals and stray multi-byte characters must not panic.
        for odd in ["\"abc\\", "'", "é\"ü", "x = 'é", "\"\\é"] {
            let spans = highlight_c(odd, &mut c);
            assert_eq!(spans.iter().map(|x| x.text.as_str()).collect::<String>(), odd);
        }
    }

    #[test]
    fn guarded_turns_panics_into_errors() {
        assert_eq!(guarded("x", || 3), Ok(3));
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let r: Result<(), String> = guarded("the decompiler", || panic!("boom"));
        std::panic::set_hook(prev);
        assert_eq!(r.unwrap_err(), "the decompiler failed unexpectedly: boom");
        assert!(!in_guard());
    }
}
