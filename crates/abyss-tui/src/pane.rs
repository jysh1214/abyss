//! Content model shared by every scrolling pane: lines of styled spans with an optional
//! fixed gutter, an optional action for Enter, and the machine-code address ranges a line
//! stands for (what links the source, disassembly and pseudo-C panes together).

use crate::text;
use crate::theme::S;
use abyss_db::{Cell, Table};

/// What Enter does on a line.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Finding(i64),
    Run(i64),
    Struct(String),
    /// A function of the current binary, by name or `0x` address (`label` is what to call
    /// it on screen). A profile row also names its run: `variant` switches to the variant
    /// that was profiled and `profile` makes the code panes show that run's samples.
    Function { spec: String, label: String, variant: Option<String>, profile: Option<i64> },
    /// Another instruction of the function on screen (a branch target).
    Address(u64),
    /// A source location: opens the function when it is known, else the file.
    Location { function: Option<String>, file: Option<String>, line: Option<i64> },
}

impl Action {
    /// Footer hint for the line under the cursor.
    pub fn hint(&self) -> String {
        match self {
            Action::Finding(id) => format!("open finding {id}"),
            Action::Run(id) => format!("open run {id}"),
            Action::Struct(name) => format!("open struct {name}"),
            Action::Function { label, .. } => format!("open {label}"),
            Action::Address(addr) => format!("go to {addr:#x}"),
            Action::Location { file: Some(file), line: Some(line), .. } => {
                format!("go to {}:{line}", file.rsplit('/').next().unwrap_or(file))
            }
            Action::Location { function: Some(f), .. } => format!("open {f}"),
            Action::Location { .. } => "go to source".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Span {
    pub text: String,
    pub style: S,
}

pub fn span(text: impl Into<String>, style: S) -> Span {
    Span { text: text.into(), style }
}

pub fn plain(text: impl Into<String>) -> Span {
    span(text, S::Plain)
}

#[derive(Debug, Clone, Default)]
pub struct Line {
    /// Fixed columns left of the text (line numbers, sample counts); not scrolled sideways.
    pub gutter: Vec<Span>,
    pub text: Vec<Span>,
    pub action: Option<Action>,
    /// Address ranges `[low, high)` of the instructions this line stands for.
    pub ranges: Vec<(u64, u64)>,
    /// Source line number, for placing the cursor by line.
    pub source_line: Option<i64>,
}

impl Line {
    pub fn new(text: Vec<Span>) -> Line {
        Line { text, ..Line::default() }
    }

    pub fn styled(text: impl Into<String>, style: S) -> Line {
        Line::new(vec![span(text, style)])
    }

    pub fn with_action(mut self, action: Option<Action>) -> Line {
        self.action = action;
        self
    }

    pub fn plain_text(&self) -> String {
        self.gutter.iter().chain(self.text.iter()).map(|s| s.text.as_str()).collect()
    }
}

/// True if any range of `a` overlaps any range of `b` (`b` sorted by start).
pub fn ranges_overlap(a: &[(u64, u64)], b: &[(u64, u64)]) -> bool {
    a.iter().any(|&(lo, hi)| {
        let i = b.partition_point(|r| r.1 <= lo);
        b.get(i).is_some_and(|r| r.0 < hi)
    })
}

/// Sort and merge ranges so [`ranges_overlap`] can binary-search them.
pub fn normalize_ranges(mut r: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    r.retain(|x| x.1 > x.0);
    r.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(r.len());
    for (lo, hi) in r {
        match out.last_mut() {
            Some(last) if lo <= last.1 => last.1 = last.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    out
}

/// A scrolling pane with a cursor line.
#[derive(Debug, Default)]
pub struct Pane {
    pub lines: Vec<Line>,
    pub cursor: usize,
    pub top: usize,
    pub hscroll: usize,
    /// Rows the pane had when it was last drawn (page size for PgUp/PgDn).
    pub height: usize,
}

impl Pane {
    pub fn set_lines(&mut self, lines: Vec<Line>) {
        self.lines = lines;
        self.clamp();
    }

    pub fn clamp(&mut self) {
        let last = self.lines.len().saturating_sub(1);
        self.cursor = self.cursor.min(last);
        self.top = self.top.min(last);
    }

    pub fn page(&self) -> usize {
        self.height.saturating_sub(1).max(1)
    }

    pub fn move_to(&mut self, row: usize) {
        self.cursor = row.min(self.lines.len().saturating_sub(1));
    }

    pub fn move_by(&mut self, delta: isize) {
        let row = self.cursor as isize + delta;
        self.move_to(row.max(0) as usize);
    }

    /// Scroll without a cursor (passive preview panes).
    pub fn scroll_by(&mut self, delta: isize) {
        let max = self.lines.len().saturating_sub(self.height.max(1));
        self.top = ((self.top as isize + delta).max(0) as usize).min(max);
        self.cursor = self.top;
    }

    pub fn scroll_sideways(&mut self, delta: isize) {
        self.hscroll = (self.hscroll as isize + delta).max(0) as usize;
    }

    /// Keep the cursor inside a window of `height` rows, with a little context around it.
    pub fn ensure_visible(&mut self, height: usize) {
        self.height = height;
        self.clamp();
        if height == 0 {
            return;
        }
        let margin = (height / 4).min(2);
        if self.cursor < self.top + margin {
            self.top = self.cursor.saturating_sub(margin);
        }
        if self.cursor + margin >= self.top + height {
            self.top = (self.cursor + margin + 1).saturating_sub(height);
        }
        let max_top = self.lines.len().saturating_sub(height);
        self.top = self.top.min(max_top);
    }

    /// Put `row` about a third of the way down the pane unless it is already visible.
    pub fn reveal(&mut self, row: usize) {
        let h = self.height.max(1);
        if row < self.top || row >= self.top + h {
            self.top = row.saturating_sub(h / 3);
        }
    }

    pub fn current(&self) -> Option<&Line> {
        self.lines.get(self.cursor)
    }

    /// First row whose source line is `line`, else the nearest row before it.
    pub fn row_of_source_line(&self, line: i64) -> Option<usize> {
        let mut best = None;
        for (i, l) in self.lines.iter().enumerate() {
            match l.source_line {
                Some(n) if n == line => return Some(i),
                Some(n) if n < line => best = Some(i),
                _ => {}
            }
        }
        best
    }

    /// Move the cursor to a row whose text contains `needle` (case-insensitive): the first
    /// one at or after `from` (after it, unless `inclusive`) when `forward`, else the last
    /// one before `from`; the search wraps around. Returns (which match, how many).
    pub fn find(&mut self, needle: &str, from: usize, forward: bool, inclusive: bool) -> Option<(usize, usize)> {
        let needle = needle.to_lowercase();
        if needle.is_empty() {
            return None;
        }
        let hits: Vec<usize> = self
            .lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.plain_text().to_lowercase().contains(&needle))
            .map(|(i, _)| i)
            .collect();
        let nth = if forward {
            hits.iter().position(|&i| if inclusive { i >= from } else { i > from }).unwrap_or(0)
        } else {
            hits.iter().rposition(|&i| i < from).unwrap_or(hits.len().saturating_sub(1))
        };
        let row = *hits.get(nth)?;
        self.move_to(row);
        Some((nth + 1, hits.len()))
    }

    /// First row that stands for code in `ranges`.
    pub fn first_linked(&self, ranges: &[(u64, u64)]) -> Option<usize> {
        if ranges.is_empty() {
            return None;
        }
        self.lines.iter().position(|l| !l.ranges.is_empty() && ranges_overlap(&l.ranges, ranges))
    }
}

/// Builds the lines of a document pane for a known width.
pub struct Doc {
    pub lines: Vec<Line>,
    pub width: usize,
}

pub struct TableStyle<'a> {
    pub indent: usize,
    /// Columns other than the last are cut to this many columns (marked with `…`).
    pub max_cell: usize,
    pub style: &'a dyn Fn(&str, &Cell, &[Cell]) -> S,
    pub action: &'a dyn Fn(&Table, &[Cell]) -> Option<Action>,
    /// Shortens paths for display.
    pub short: &'a dyn Fn(&str) -> String,
}

impl Doc {
    pub fn new(width: usize) -> Doc {
        Doc { lines: Vec::new(), width: width.max(20) }
    }

    pub fn blank(&mut self) {
        if self.lines.last().is_some_and(|l| !l.text.is_empty()) {
            self.lines.push(Line::default());
        }
    }

    pub fn push(&mut self, line: Line) {
        self.lines.push(line);
    }

    pub fn line(&mut self, spans: Vec<Span>) {
        self.lines.push(Line::new(spans));
    }

    /// A section title: `── title ─────`.
    pub fn heading(&mut self, title: &str, style: S) {
        self.blank();
        let used = 3 + text::width(title) + 1;
        let fill = self.width.saturating_sub(used + 1);
        self.lines.push(Line::new(vec![
            span("── ", S::Dim),
            span(title, style),
            span(format!(" {}", "─".repeat(fill)), S::Dim),
        ]));
    }

    /// Wrapped text with an indent.
    pub fn para(&mut self, indent: usize, body: &str, style: S, action: Option<Action>) {
        let room = self.width.saturating_sub(indent + 1);
        for part in text::wrap(&text::clean(body, 4), room) {
            self.lines.push(Line::new(vec![plain(" ".repeat(indent)), span(part, style)]).with_action(action.clone()));
        }
    }

    /// `key  value`, the value wrapped under itself.
    pub fn kv(&mut self, key: &str, key_width: usize, value: &str, style: S, action: Option<Action>) {
        let indent = 1 + key_width + 2;
        let room = self.width.saturating_sub(indent + 1);
        for (i, part) in text::wrap(&text::clean(value, 4), room).into_iter().enumerate() {
            let head = if i == 0 { format!(" {key:<key_width$}  ") } else { " ".repeat(indent) };
            self.lines.push(Line::new(vec![span(head, S::Dim), span(part, style)]).with_action(action.clone()));
        }
    }

    /// An aligned table. Numeric columns are right-aligned; a long last column wraps.
    pub fn table(&mut self, table: &Table, ts: &TableStyle) {
        let n = table.cols.len();
        if n == 0 {
            return;
        }
        let cells: Vec<Vec<String>> = table
            .rows
            .iter()
            .map(|r| {
                r.iter()
                    .enumerate()
                    .map(|(i, c)| {
                        let shown = text::flat(&(ts.short)(&c.show()));
                        if i + 1 < n {
                            text::ellipsis(&shown, ts.max_cell)
                        } else {
                            shown
                        }
                    })
                    .collect()
            })
            .collect();
        let mut widths: Vec<usize> = table.cols.iter().map(|c| text::width(c)).collect();
        let mut numeric = vec![true; n];
        for (r, row) in table.rows.iter().enumerate() {
            for (i, cell) in row.iter().enumerate().take(n) {
                widths[i] = widths[i].max(text::width(&cells[r][i]));
                if !matches!(cell, Cell::Int(_) | Cell::Real(_) | Cell::Null) {
                    numeric[i] = false;
                }
            }
        }
        let pad = " ".repeat(ts.indent);
        let last_start = ts.indent + widths[..n - 1].iter().map(|w| w + 2).sum::<usize>();
        let last_room = self.width.saturating_sub(last_start + 1);
        let text_last = !numeric[n - 1];
        let wrap_last = text_last && last_room >= 24;
        // Too narrow for a text column at the end (a message, usually): give it lines of
        // its own under each row instead of pushing it off the right edge.
        let widest_last = cells.iter().map(|r| r.get(n - 1).map_or(0, |c| text::width(c))).max().unwrap_or(0);
        let stacked = text_last && n > 1 && !wrap_last && widest_last > last_room;
        let main_cols = if stacked { n - 1 } else { n };

        let mut header = vec![plain(pad.clone())];
        for (i, title) in table.cols.iter().enumerate().take(main_cols) {
            let w = widths[i];
            let cell = if numeric[i] {
                format!("{title:>w$}")
            } else if i + 1 == n {
                title.clone()
            } else {
                format!("{title:<w$}")
            };
            header.push(span(cell, S::Dim));
            if i + 1 < main_cols {
                header.push(plain("  "));
            }
        }
        if stacked && last_start + 4 + text::width(&table.cols[n - 1]) < self.width {
            header.push(span(format!("  / {}", table.cols[n - 1]), S::Dim));
        }
        self.lines.push(Line::new(header));

        for (r, row) in table.rows.iter().enumerate() {
            let action = (ts.action)(table, row);
            let mut spans = vec![plain(pad.clone())];
            let mut extra: Vec<String> = Vec::new();
            for i in 0..main_cols.min(row.len()) {
                let w = widths[i];
                let style = (ts.style)(&table.cols[i], &row[i], row);
                let shown = &cells[r][i];
                let fill = " ".repeat(w.saturating_sub(text::width(shown)));
                if i + 1 == n && text_last {
                    if wrap_last && text::width(shown) > last_room {
                        let mut parts = text::wrap(shown, last_room).into_iter();
                        spans.push(span(parts.next().unwrap_or_default(), style));
                        extra.extend(parts);
                    } else {
                        spans.push(span(shown.clone(), style));
                    }
                } else if numeric[i] {
                    spans.push(span(format!("{fill}{shown}"), style));
                } else {
                    spans.push(span(format!("{shown}{fill}"), style));
                }
                if i + 1 < main_cols {
                    spans.push(plain("  "));
                }
            }
            self.lines.push(Line::new(spans).with_action(action.clone()));
            let style = (ts.style)(&table.cols[n - 1], row.get(n - 1).unwrap_or(&Cell::Null), row);
            let extra_indent = if stacked { ts.indent + 4 } else { last_start };
            if stacked {
                let room = self.width.saturating_sub(extra_indent + 1);
                extra = text::wrap(cells[r].get(n - 1).map(String::as_str).unwrap_or(""), room);
            }
            for part in extra {
                self.lines
                    .push(Line::new(vec![plain(" ".repeat(extra_indent)), span(part, style)]).with_action(action.clone()));
            }
        }
        if table.more > 0 {
            self.lines.push(Line::styled(format!("{pad}… {} more rows not loaded", table.more), S::Warning));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlap_and_merge() {
        let link = normalize_ranges(vec![(30, 40), (10, 20), (18, 25), (5, 5)]);
        assert_eq!(link, [(10, 25), (30, 40)]);
        assert!(ranges_overlap(&[(24, 26)], &link));
        assert!(!ranges_overlap(&[(25, 30)], &link));
        assert!(ranges_overlap(&[(0, 1), (39, 40)], &link));
        assert!(!ranges_overlap(&[(40, 50)], &link));
        assert!(!ranges_overlap(&[], &link));
    }

    #[test]
    fn cursor_stays_in_view() {
        let mut p = Pane::default();
        p.set_lines((0..100).map(|i| Line::styled(i.to_string(), S::Plain)).collect());
        p.ensure_visible(10);
        p.move_by(50);
        p.ensure_visible(10);
        assert!(p.top <= 50 && 50 < p.top + 10);
        p.move_by(1000);
        p.ensure_visible(10);
        assert_eq!((p.cursor, p.top), (99, 90));
        p.move_by(-1000);
        p.ensure_visible(10);
        assert_eq!((p.cursor, p.top), (0, 0));
        p.ensure_visible(0);
        p.set_lines(Vec::new());
        p.move_by(3);
        p.ensure_visible(5);
        assert_eq!(p.cursor, 0);
    }

    #[test]
    fn find_wraps_in_both_directions() {
        let mut p = Pane::default();
        p.set_lines(["alpha", "Beta", "gamma", "beta again", "delta"].iter().map(|t| Line::styled(*t, S::Plain)).collect());
        assert_eq!(p.find("BETA", 0, true, true), Some((1, 2)));
        assert_eq!(p.cursor, 1);
        assert_eq!(p.find("beta", 1, true, false), Some((2, 2)));
        assert_eq!(p.cursor, 3);
        assert_eq!(p.find("beta", 3, true, false), Some((1, 2)));
        assert_eq!(p.cursor, 1);
        assert_eq!(p.find("beta", 1, false, false), Some((2, 2)));
        assert_eq!(p.cursor, 3);
        assert_eq!(p.find("zeta", 0, true, true), None);
        assert_eq!(p.find("", 0, true, true), None);
        assert_eq!(p.cursor, 3);
    }

    #[test]
    fn tables_align_and_wrap() {
        let t = Table {
            cols: vec!["n".into(), "name".into(), "message".into()],
            rows: vec![
                vec![Cell::Int(7), Cell::Text("a".into()), Cell::Text("short".into())],
                vec![Cell::Int(123), Cell::Text("bbbb".into()), Cell::Text("word ".repeat(20))],
            ],
            more: 2,
        };
        let mut d = Doc::new(50);
        d.table(
            &t,
            &TableStyle { indent: 1, max_cell: 40, style: &|_, _, _| S::Plain, action: &|_, _| None, short: &|s| s.to_string() },
        );
        let lines: Vec<String> = d.lines.iter().map(|l| l.plain_text()).collect();
        assert_eq!(lines[0], "   n  name  message");
        assert_eq!(lines[1], "   7  a     short");
        assert!(lines[2].starts_with(" 123  bbbb  word word"));
        assert!(lines.iter().all(|l| text::width(l) <= 50), "{lines:#?}");
        assert!(lines[3].starts_with("            word"));
        assert!(lines.last().unwrap().contains("2 more rows"));
    }
}
