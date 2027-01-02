//! abyss-check: abyss's own static checks.
//!
//! The compiler plugin writes the body of every function as a tree (see [`tree`]); the
//! checks here read those trees and nothing else, so they see the program as the
//! compiler does: with its real types, sizes and constants, for the configuration that
//! is built.
//!
//! * `flow` follows what the variables hold and reports where a value the program
//!   takes is one it must not have: an index outside its array, an access past the end
//!   of an allocation, arithmetic that does not fit its type, memory used as it came
//!   from an allocation that can fail.
//! * `patterns` reports what is wrong as written, whatever the values.
//!
//! They complement the clang static analyzer, which abyss runs as well: what that one
//! reports (null pointers, uninitialised values, leaks, use after free) is not looked
//! for a second time here.

mod flow;
mod patterns;
pub mod tree;

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;

/// A line of the source that explains a finding: where a value comes from.
#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub line: u32,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    /// `abyss.array-index`, `abyss.buffer-size`, ...
    pub rule: String,
    /// `warning` for a defect, `note` for what is merely doubtful.
    pub severity: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    /// The function, by the name the linker knows.
    pub function: String,
    pub message: String,
    pub notes: Vec<Note>,
}

impl Finding {
    pub fn to_json(&self) -> Value {
        json!({
            "rule": self.rule,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "function": self.function,
            "message": self.message,
            "notes": self.notes.iter().map(|n| json!({ "line": n.line, "text": n.text })).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Option<Finding> {
        let text = |key: &str| v.get(key).and_then(Value::as_str).map(str::to_string);
        let number = |key: &str| v.get(key).and_then(Value::as_u64).map(|n| n as u32);
        Some(Finding {
            rule: text("rule")?,
            severity: text("severity")?,
            file: text("file")?,
            line: number("line")?,
            col: number("col").unwrap_or(0),
            function: text("function").unwrap_or_default(),
            message: text("message")?,
            notes: v
                .get("notes")
                .and_then(Value::as_array)
                .map(|notes| {
                    notes
                        .iter()
                        .filter_map(|n| Some(Note { line: n.get("line")?.as_u64()? as u32, text: n.get("text")?.as_str()?.to_string() }))
                        .collect()
                })
                .unwrap_or_default(),
        })
    }
}

pub use flow::Summaries;

/// Everything the checks find in one function, by itself.
pub fn check_function(f: &tree::Function) -> Vec<Finding> {
    check_function_among(f, &Summaries::default())
}

/// Everything the checks find in one function, given what is known of the others.
pub fn check_function_among(f: &tree::Function, others: &Summaries) -> Vec<Finding> {
    let mut findings = flow::Flow::new(f, others).run();
    findings.extend(patterns::run(f));
    // Code that came into the body from another file has no line to point at.
    findings.retain(|finding| finding.line != 0);
    findings
}

/// What came of checking the bodies in one file of the plugin's.
#[derive(Debug, Default)]
pub struct Checked {
    pub findings: Vec<Finding>,
    /// How many functions were read.
    pub functions: usize,
    /// Functions that could not be read or checked, and why. None is expected: the
    /// plugin and this crate are one version of one format.
    pub problems: Vec<String>,
}

/// One line of the plugin's. A tree nests as deep as the code it is the tree of, which
/// the plugin bounds; the bound of the JSON reader is lower and is for input nobody
/// vouches for.
fn record_of(line: &str) -> serde_json::Result<Value> {
    let mut reader = serde_json::Deserializer::from_str(line);
    reader.disable_recursion_limit();
    let value = Value::deserialize(&mut reader)?;
    reader.end()?;
    Ok(value)
}

/// What the functions in `text` are to one another: see [`Summaries`]. A function
/// that returns one number is short, so only short records are read for this.
fn summaries(text: &str) -> Summaries {
    let mut constants: std::collections::HashMap<String, Option<i128>> = std::collections::HashMap::new();
    for line in text.lines().filter(|line| line.len() < 1024) {
        let Ok(record) = record_of(line) else { continue };
        if record.get("k").and_then(Value::as_str) != Some("body") {
            continue;
        }
        // Another definition may be the one that is linked in.
        if record.get("weak").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Ok(function) = tree::function_of(&record) else { continue };
        let value = std::panic::catch_unwind(|| flow::constant_result(&function)).ok().flatten();
        // Two functions of one name (overloads, instances of a template) are none.
        constants.entry(function.display.clone()).and_modify(|known| *known = None).or_insert(value);
    }
    // A longer record of the same name is another function of that name.
    for line in text.lines().filter(|line| line.len() >= 1024) {
        if let Some(name) = line.split("\"display\":\"").nth(1).and_then(|rest| rest.split('"').next()) {
            constants.remove(name);
        }
    }
    Summaries { constants: constants.into_iter().filter_map(|(name, value)| Some((name, value?))).collect() }
}

/// Check every `body` record in `text`: JSON lines as the plugin writes them.
///
/// The trees are followed by recursion: call this where there is stack for it, or use
/// [`check_file`], which sees to that.
pub fn check_text(text: &str) -> Checked {
    let mut out = Checked::default();
    let others = summaries(text);
    for line in text.lines() {
        let Ok(record) = record_of(line) else {
            if !line.trim().is_empty() {
                out.problems.push("a line that is not JSON".to_string());
            }
            continue;
        };
        if record.get("k").and_then(Value::as_str) != Some("body") {
            continue;
        }
        let name = record.get("name").and_then(Value::as_str).unwrap_or("?").to_string();
        let function = match tree::function_of(&record) {
            Ok(function) => function,
            Err(e) => {
                out.problems.push(format!("{name}: {e}"));
                continue;
            }
        };
        out.functions += 1;
        // A function the checks cannot cope with must not take the others with it, nor
        // the build it is part of.
        match std::panic::catch_unwind(|| check_function_among(&function, &others)) {
            Ok(findings) => out.findings.extend(findings),
            Err(_) => out.problems.push(format!("{name}: the checks gave up on this function")),
        }
    }
    out.findings.sort_by(|a, b| (&a.file, a.line, a.col, &a.rule).cmp(&(&b.file, b.line, b.col, &b.rule)));
    out.findings.dedup_by(|a, b| a.file == b.file && a.line == b.line && a.col == b.col && a.rule == b.rule);
    out
}

/// Check the bodies in a file of the plugin's.
pub fn check_file(path: &Path) -> Result<Checked> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    // Stack for the deepest tree the plugin writes, with room to spare. It is address
    // space: only what is used becomes memory.
    let worker = std::thread::Builder::new().stack_size(1 << 30).spawn(move || check_text(&text)).context("starting the checks")?;
    worker.join().map_err(|_| anyhow!("the checks stopped on {}", path.display()))
}

/// Write what the checks found as JSON lines: a `finding` record for each finding, and
/// one `checked` record, which is last and says that the file is whole.
pub fn write_findings(path: &Path, checked: &Checked) -> Result<()> {
    let mut text = String::new();
    for finding in &checked.findings {
        let mut record = finding.to_json();
        record["k"] = json!("finding");
        text.push_str(&record.to_string());
        text.push('\n');
    }
    text.push_str(&json!({ "k": "checked", "functions": checked.functions, "problems": checked.problems }).to_string());
    text.push('\n');
    // Under another name first: a reader never sees half of it.
    let partial = path.with_extension("partial");
    std::fs::File::create(&partial)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .with_context(|| format!("writing {}", partial.display()))?;
    std::fs::rename(&partial, path).with_context(|| format!("writing {}", path.display()))
}

/// Read a file [`write_findings`] wrote.
pub fn read_findings(path: &Path) -> Result<Checked> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut checked = Checked::default();
    let mut whole = false;
    for line in text.lines() {
        let record: Value = serde_json::from_str(line).with_context(|| format!("{}: a line that is not JSON", path.display()))?;
        match record.get("k").and_then(Value::as_str) {
            Some("finding") => checked.findings.extend(Finding::from_json(&record)),
            Some("checked") => {
                whole = true;
                checked.functions = record.get("functions").and_then(Value::as_u64).unwrap_or(0) as usize;
                checked.problems = record
                    .get("problems")
                    .and_then(Value::as_array)
                    .map(|problems| problems.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default();
            }
            _ => {}
        }
    }
    if !whole {
        return Err(anyhow!("{} is cut short", path.display()));
    }
    Ok(checked)
}
