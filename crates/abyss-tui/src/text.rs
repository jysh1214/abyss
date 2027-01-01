//! Text helpers: display width, cleaning report text for the terminal, cutting and wrapping.

use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Display width in terminal columns.
pub fn width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

fn char_width(c: char) -> usize {
    UnicodeWidthChar::width(c).unwrap_or(0)
}

/// One line of text that is safe to put on the screen: tabs become spaces up to the next
/// multiple of `tab`, line breaks become spaces and other control characters become `·`
/// (program output and report strings can contain escape sequences).
pub fn clean(s: &str, tab: usize) -> String {
    let mut out = String::with_capacity(s.len());
    let mut col = 0usize;
    for c in s.chars() {
        match c {
            '\t' => {
                let n = if tab == 0 { 1 } else { tab - col % tab };
                for _ in 0..n {
                    out.push(' ');
                }
                col += n;
            }
            '\n' | '\r' => {
                out.push(' ');
                col += 1;
            }
            c if c.is_control() => {
                out.push('·');
                col += 1;
            }
            c => {
                out.push(c);
                col += char_width(c);
            }
        }
    }
    out
}

/// Table cell text: one line, no control characters.
pub fn flat(s: &str) -> String {
    clean(s, 0)
}

/// The longest prefix of `s` that fits in `max` columns.
pub fn take_cols(s: &str, max: usize) -> &str {
    let mut used = 0usize;
    for (i, c) in s.char_indices() {
        let w = char_width(c);
        if used + w > max {
            return &s[..i];
        }
        used += w;
    }
    s
}

/// `s` without its first `n` columns (a wide character cut in half is dropped).
pub fn skip_cols(s: &str, n: usize) -> &str {
    if n == 0 {
        return s;
    }
    let mut used = 0usize;
    for (i, c) in s.char_indices() {
        if used >= n {
            return &s[i..];
        }
        used += char_width(c);
    }
    ""
}

/// `s` cut to `max` columns; a cut is marked with `…`.
pub fn ellipsis(s: &str, max: usize) -> String {
    if width(s) <= max {
        return s.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut out = take_cols(s, max - 1).to_string();
    out.push('…');
    out
}

/// Like [`ellipsis`] but keeps the end of the text, for paths: `…/build/demo`.
pub fn ellipsis_left(s: &str, max: usize) -> String {
    let w = width(s);
    if w <= max {
        return s.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut out = String::from("…");
    out.push_str(skip_cols(s, w - (max - 1)));
    out
}

/// Word-wrap `s` to `max` columns. Words longer than a line are broken.
pub fn wrap(s: &str, max: usize) -> Vec<String> {
    let max = max.max(8);
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut used = 0usize;
    for word in s.split(' ').filter(|w| !w.is_empty()) {
        let mut word = word;
        let mut w = width(word);
        if used > 0 && used + 1 + w > max {
            lines.push(std::mem::take(&mut line));
            used = 0;
        }
        while w > max {
            // A word that cannot fit on any line: fill this line and continue on the next.
            let room = max - used - usize::from(used > 0);
            if used > 0 {
                line.push(' ');
            }
            let head = take_cols(word, room.max(1));
            if head.is_empty() {
                break;
            }
            line.push_str(head);
            lines.push(std::mem::take(&mut line));
            used = 0;
            word = &word[head.len()..];
            w = width(word);
        }
        if used > 0 {
            line.push(' ');
            used += 1;
        }
        line.push_str(word);
        used += w;
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// `path:line` (optionally `path:line:col`) split into its parts.
pub fn split_loc(loc: &str) -> Option<(&str, i64)> {
    let (head, last) = loc.rsplit_once(':')?;
    let last: i64 = last.parse().ok()?;
    if let Some((path, line)) = head.rsplit_once(':') {
        if let Ok(line) = line.parse::<i64>() {
            if !path.is_empty() {
                return Some((path, line));
            }
        }
    }
    if head.is_empty() {
        return None;
    }
    Some((head, last))
}

/// A JSON array of strings (how the report stores argv, probe expressions and probe
/// values) as a list; anything else yields the text itself as one element.
pub fn json_list(s: &str) -> Vec<String> {
    match serde_json::from_str::<serde_json::Value>(s) {
        Ok(serde_json::Value::Array(items)) => items
            .into_iter()
            .map(|v| match v {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            })
            .collect(),
        _ => vec![s.to_string()],
    }
}

/// A command line from the report's JSON argv, quoted only where needed.
pub fn command_line(argv_json: &str) -> String {
    json_list(argv_json)
        .iter()
        .map(|a| {
            if a.is_empty() || a.chars().any(|c| c.is_whitespace() || "\"'\\$&|;<>()*?".contains(c)) {
                format!("'{}'", a.replace('\'', "'\\''"))
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cutting_respects_wide_characters() {
        assert_eq!(ellipsis("hello", 5), "hello");
        assert_eq!(ellipsis("hello!", 5), "hell…");
        assert_eq!(width(&ellipsis("漢字漢字", 5)), 5);
        assert_eq!(ellipsis_left("/a/b/c/demo", 6), "…/demo");
        assert_eq!(skip_cols("abcdef", 2), "cdef");
        assert_eq!(skip_cols("ab", 5), "");
        assert_eq!(take_cols("漢字", 3), "漢");
    }

    #[test]
    fn cleaning_removes_control_characters() {
        assert_eq!(clean("a\tb", 4), "a   b");
        assert_eq!(clean("\x1b[31mred", 4), "·[31mred");
        assert_eq!(flat("a\nb"), "a b");
    }

    #[test]
    fn wrapping_breaks_long_words() {
        assert_eq!(wrap("aaa bbb ccc", 8), ["aaa bbb", "ccc"]);
        let long = "x".repeat(30);
        let lines = wrap(&long, 10);
        assert!(lines.iter().all(|l| width(l) <= 10), "{lines:?}");
        assert_eq!(lines.concat(), long);
        assert_eq!(wrap("", 10), [""]);
    }

    #[test]
    fn locations_split() {
        assert_eq!(split_loc("/a/b.c:12"), Some(("/a/b.c", 12)));
        assert_eq!(split_loc("/a/b.c:12:5"), Some(("/a/b.c", 12)));
        assert_eq!(split_loc("/usr/lib/libc.so.6"), None);
        assert_eq!(split_loc("-"), None);
    }

    #[test]
    fn json_lists() {
        assert_eq!(json_list(r#"["a","b c"]"#), ["a", "b c"]);
        assert_eq!(json_list("not json"), ["not json"]);
        assert_eq!(command_line(r#"["demo","dot","a b"]"#), "demo dot 'a b'");
    }
}
