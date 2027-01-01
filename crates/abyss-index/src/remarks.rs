//! Reader for the YAML that `-fsave-optimization-record` writes. The format is a stream
//! of flat documents, so a line-oriented reader is enough and avoids a YAML dependency.

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Remark {
    /// passed | missed | analysis
    pub kind: String,
    pub pass: String,
    pub name: String,
    /// Linkage name of the function the remark is about.
    pub function: String,
    /// As written in the record: relative to the compile's working directory.
    pub file: String,
    pub line: i64,
    pub col: i64,
    /// The `Args` values joined into the sentence the compiler would print.
    pub message: String,
}

/// Remarks worth keeping. Passes that only report per-function bookkeeping (instruction
/// counts, stack size, spill counts) would outnumber everything else and are available
/// from other tables.
pub fn is_interesting(r: &Remark) -> bool {
    !matches!(r.pass.as_str(), "asm-printer" | "prolog-epilog" | "regalloc" | "size-info" | "stack-frame-layout")
}

fn scalar(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].replace("''", "'")
    } else if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].replace("\\n", "\n").replace("\\\"", "\"").replace("\\\\", "\\")
    } else {
        t.to_string()
    }
}

/// `{ File: vec.c, Line: 35, Column: 13 }` -> (file, line, column)
fn debug_loc(raw: &str) -> (String, i64, i64) {
    let inner = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let (mut file, mut line, mut col) = (String::new(), 0, 0);
    // The file name may contain commas; split on the known keys instead.
    if let Some(start) = inner.find("File:") {
        let rest = &inner[start + 5..];
        let end = rest.rfind(", Line:").unwrap_or(rest.len());
        file = scalar(&rest[..end]);
    }
    if let Some(start) = inner.rfind("Line:") {
        let rest = &inner[start + 5..];
        line = rest.split(',').next().unwrap_or("").trim().parse().unwrap_or(0);
    }
    if let Some(start) = inner.rfind("Column:") {
        col = inner[start + 7..].trim().parse().unwrap_or(0);
    }
    (file, line, col)
}

pub fn parse(text: &str) -> Vec<Remark> {
    let mut out = Vec::new();
    let mut current: Option<Remark> = None;
    let mut in_args = false;
    for line in text.lines() {
        if let Some(kind) = line.strip_prefix("--- !") {
            if let Some(done) = current.take() {
                out.push(done);
            }
            let kind = kind.trim();
            current = Some(Remark {
                kind: if kind.starts_with("Passed") {
                    "passed"
                } else if kind.starts_with("Missed") {
                    "missed"
                } else {
                    "analysis"
                }
                .to_string(),
                ..Default::default()
            });
            in_args = false;
            continue;
        }
        let Some(r) = current.as_mut() else { continue };
        if line == "..." {
            out.push(current.take().unwrap());
            in_args = false;
            continue;
        }
        if !line.starts_with(' ') {
            in_args = false;
            if let Some(v) = line.strip_prefix("Pass:") {
                r.pass = scalar(v);
            } else if let Some(v) = line.strip_prefix("Name:") {
                r.name = scalar(v);
            } else if let Some(v) = line.strip_prefix("Function:") {
                r.function = scalar(v);
            } else if let Some(v) = line.strip_prefix("DebugLoc:") {
                (r.file, r.line, r.col) = debug_loc(v);
            } else if line.starts_with("Args:") {
                in_args = true;
            }
            continue;
        }
        if in_args {
            // "  - Key:   value" starts an argument; deeper lines (a nested DebugLoc)
            // describe it and add nothing to the sentence.
            if let Some(item) = line.strip_prefix("  - ") {
                if let Some((_, value)) = item.split_once(':') {
                    r.message.push_str(&scalar(value));
                }
            }
        }
    }
    if let Some(done) = current {
        out.push(done);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_remark_stream() {
        let text = "--- !Missed\nPass:            loop-vectorize\nName:            MissedDetails\nDebugLoc:        { File: vec.c, Line: 34, Column: 5 }\nFunction:        vec_dot\nArgs:\n  - String:          loop not vectorized\n...\n--- !Passed\nPass:            inline\nName:            Inlined\nDebugLoc:        { File: 'a, b.c', Line: 41, Column: 17 }\nFunction:        vec_norm\nArgs:\n  - String:          ''''\n  - Callee:          vec_dot\n    DebugLoc:        { File: vec.c, Line: 30, Column: 0 }\n  - String:          ''' inlined into '''\n  - Caller:          vec_norm\n    DebugLoc:        { File: vec.c, Line: 39, Column: 0 }\n  - String:          ''''\n...\n--- !AnalysisFPCommute\nPass:            loop-vectorize\nName:            CantReorderFPOps\nFunction:        vec_dot\nArgs:\n  - String:          'cannot prove it is safe'\n...\n";
        let r = parse(text);
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].kind.as_str(), r[0].pass.as_str(), r[0].line, r[0].col), ("missed", "loop-vectorize", 34, 5));
        assert_eq!(r[0].message, "loop not vectorized");
        assert_eq!(r[1].file, "a, b.c");
        assert_eq!(r[1].message, "'vec_dot' inlined into 'vec_norm'");
        assert_eq!(r[2].kind, "analysis");
        assert_eq!(r[2].line, 0);
        assert!(is_interesting(&r[0]));
    }
}
