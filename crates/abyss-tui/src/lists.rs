//! The five top-level lists: which columns each one shows (and which are dropped first on
//! a narrow terminal) and how a query row becomes a display row.

use crate::draw::{Column, Row, Rows};
use crate::text;
use crate::theme::S;
use abyss_db::{Cell, Table};
use std::collections::HashSet;

/// Paths inside the project are shown relative to its root, like the CLI does. This is
/// also where a path the report names is turned into a file of this machine: the report
/// may have been written somewhere else.
#[derive(Debug, Clone)]
pub struct Short {
    places: abyss_db::relocate::Places,
}

impl Short {
    /// For a project's report, wherever it was written.
    pub fn for_project(project: &abyss_db::project::Project) -> Short {
        Short { places: abyss_db::relocate::Places::open(project) }
    }

    pub fn path(&self, s: &str) -> String {
        self.places.short(s)
    }

    /// True when the report was written under another project root than this one.
    pub fn moved(&self) -> bool {
        self.places.moved()
    }

    /// The source file a recorded path stands for on this machine.
    pub fn source(&self, stored: &str) -> Option<String> {
        self.places.source(stored).map(|p| p.to_string_lossy().into_owned())
    }

    /// The files that may be the recorded binary, best first; the build id decides.
    pub fn binary(&self, stored: &str, build_id: &str) -> Vec<String> {
        self.places.binary(stored, build_id).into_iter().map(|p| p.to_string_lossy().into_owned()).collect()
    }
}

/// The style for a cell, by the name of its column. One rule for lists and detail tables,
/// so "missed" or "error" looks the same everywhere.
pub fn style_cell(col: &str, cell: &Cell) -> S {
    let value = match cell {
        Cell::Null => return S::Dim,
        Cell::Text(s) => s.as_str(),
        Cell::Int(0) if matches!(col, "findings" | "missed" | "seen" | "probe_hits" | "samples" | "pad" | "self" | "hits") => {
            return S::Dim
        }
        Cell::Int(n) => {
            return match col {
                "findings" if *n > 0 => S::Error,
                "missed" | "pad" if *n > 0 => S::Warning,
                "exit" if *n != 0 => S::Warning,
                _ => S::Plain,
            }
        }
        Cell::Real(v) => {
            return match col {
                "self_pct" | "pct" | "total_pct" if *v >= 20.0 => S::Hotter,
                "self_pct" | "pct" | "total_pct" if *v > 0.0 => S::Hot,
                "self_pct" | "pct" | "total_pct" => S::Dim,
                _ => S::Plain,
            }
        }
    };
    match col {
        "sev" | "severity" => match value {
            "error" => S::Error,
            "warning" => S::Warning,
            _ => S::Dim,
        },
        "kind" => match value {
            "missed" => S::Warning,
            "analysis" => S::Dim,
            _ => S::Plain,
        },
        "status" => match value {
            "signaled" | "sanitizer" | "error" => S::Error,
            "timeout" => S::Warning,
            "running" => S::AccentBold,
            _ => S::Plain,
        },
        "signal" => S::Error,
        "addr" | "base" | "build_id" | "start" | "range_start" => S::Dim,
        "fate" if value == "inlined" => S::Accent,
        _ => S::Plain,
    }
}

fn cell<'a>(t: &'a Table, row: &'a [Cell], name: &str) -> &'a Cell {
    t.col(name).and_then(|i| row.get(i)).unwrap_or(&Cell::Null)
}

fn shown(c: &Cell) -> String {
    text::flat(&c.show())
}

// ------------------------------------------------------------------------------ functions

pub const FUNCTION_COLS: &[Column] = &[
    Column::new("function", 24, 60).flex(),
    Column::new("size", 4, 8).right(),
    Column::new("frame", 5, 8).right().prio(3),
    Column::new("location", 8, 28).prio(2).keep_end(),
    Column::new("cx", 2, 5).right().prio(4),
    Column::new("find", 4, 5).right().prio(1),
    Column::new("miss", 4, 5).right().prio(2),
    Column::new("hot%", 5, 6).right().prio(1),
    Column::new("addr", 6, 18).prio(6),
    Column::new("ir", 3, 8).right().prio(7),
];

/// Query column that each display column of the function list sorts by.
pub const FUNCTION_QUERY_COLS: &[&str] =
    &["function", "size", "frame", "loc", "cx", "findings", "missed", "self_pct", "addr", "ir_insts"];

pub fn function_rows(t: &Table, short: &Short) -> Rows {
    let rows = t
        .rows
        .iter()
        .map(|r| {
            let mut cells = Vec::with_capacity(FUNCTION_QUERY_COLS.len());
            let mut styles = Vec::with_capacity(FUNCTION_QUERY_COLS.len());
            for name in FUNCTION_QUERY_COLS {
                let c = cell(t, r, name);
                cells.push(if *name == "loc" { short.path(&shown(c)) } else { shown(c) });
                styles.push(match *name {
                    "function" => S::Plain,
                    "addr" | "ir_insts" => S::Dim,
                    other => style_cell(other, c),
                });
            }
            Row { key: format!("{}@{}", cells[0], cells[8]), cells, styles, mark: None, raw: r.clone() }
        })
        .collect();
    Rows::new(rows, t.more)
}

// ------------------------------------------------------------------------------- findings

pub const FINDING_COLS: &[Column] = &[
    Column::new("id", 2, 6).right(),
    Column::new("sev", 4, 4),
    Column::new("facet", 5, 8),
    Column::new("rule", 10, 22),
    Column::new("function", 8, 24).prio(2),
    Column::new("location", 8, 22).prio(1).keep_end(),
    Column::new("variants", 6, 22).prio(3),
    Column::new("seen", 4, 5).right().prio(4),
    Column::new("message", 24, 400).flex(),
];

/// Severity as the lists show it (the full word is in the detail).
fn short_severity(sev: &str) -> &str {
    match sev {
        "error" => "err",
        "warning" => "warn",
        other => other,
    }
}

pub fn finding_rows(t: &Table, short: &Short, known: &HashSet<i64>, filter: &str) -> Rows {
    let needle = filter.to_lowercase();
    let rows = t
        .rows
        .iter()
        .filter_map(|r| {
            let id = cell(t, r, "id").as_i64().unwrap_or(0);
            let sev = shown(cell(t, r, "sev"));
            let cells = vec![
                id.to_string(),
                short_severity(&sev).to_string(),
                shown(cell(t, r, "facet")),
                shown(cell(t, r, "rule")),
                shown(cell(t, r, "function")),
                short.path(&shown(cell(t, r, "loc"))),
                shown(cell(t, r, "variants")),
                shown(cell(t, r, "seen")),
                short.path(&shown(cell(t, r, "message"))),
            ];
            if !needle.is_empty() && !cells.iter().any(|c| c.to_lowercase().contains(&needle)) {
                return None;
            }
            let sev_style = style_cell("sev", cell(t, r, "sev"));
            let styles = vec![S::Dim, sev_style, S::Bold, sev_style, S::Plain, S::Plain, S::Dim, S::Dim, S::Plain];
            let mark = (!known.contains(&id)).then_some(('+', S::AccentBold));
            Some(Row { key: id.to_string(), cells, styles, mark, raw: r.clone() })
        })
        .collect();
    Rows::new(rows, t.more)
}

// ----------------------------------------------------------------------------------- runs

pub const RUN_COLS: &[Column] = &[
    Column::new("id", 2, 6).right(),
    Column::new("variant", 5, 16),
    Column::new("kind", 4, 10),
    Column::new("status", 6, 9),
    Column::new("result", 4, 8),
    Column::new("ms", 3, 8).right().prio(2),
    Column::new("find", 4, 5).right().prio(1),
    Column::new("hits", 4, 7).right().prio(3),
    Column::new("samples", 7, 8).right().prio(2),
    Column::new("command", 12, 400).flex(),
];

/// The command of a run without the build directory in front of the program name.
pub fn run_command(argv_json: &str) -> String {
    let mut argv = text::json_list(argv_json);
    if let Some(program) = argv.first_mut() {
        if let Some(base) = program.rsplit('/').next() {
            *program = base.to_string();
        }
    }
    let json = serde_json::to_string(&argv).unwrap_or_default();
    text::flat(&text::command_line(&json))
}

pub fn run_rows(t: &Table, seen_max: i64, filter: &str) -> Rows {
    let needle = filter.to_lowercase();
    let rows = t
        .rows
        .iter()
        .filter_map(|r| {
            let id = cell(t, r, "id").as_i64().unwrap_or(0);
            let status = shown(cell(t, r, "status"));
            let (result, result_style) = match (cell(t, r, "signal"), cell(t, r, "exit")) {
                (Cell::Text(sig), _) => (text::flat(sig), S::Error),
                (_, Cell::Int(0)) => ("0".to_string(), S::Dim),
                (_, Cell::Int(code)) => (code.to_string(), S::Warning),
                _ => ("-".to_string(), S::Dim),
            };
            let cells = vec![
                id.to_string(),
                shown(cell(t, r, "variant")),
                shown(cell(t, r, "kind")),
                status.clone(),
                result,
                shown(cell(t, r, "ms")),
                shown(cell(t, r, "findings")),
                shown(cell(t, r, "probe_hits")),
                shown(cell(t, r, "samples")),
                run_command(&cell(t, r, "argv").show()),
            ];
            if !needle.is_empty() && !cells.iter().any(|c| c.to_lowercase().contains(&needle)) {
                return None;
            }
            let styles = vec![
                S::Dim,
                S::Plain,
                S::Plain,
                style_cell("status", cell(t, r, "status")),
                result_style,
                S::Dim,
                style_cell("findings", cell(t, r, "findings")),
                style_cell("probe_hits", cell(t, r, "probe_hits")),
                if cell(t, r, "samples").as_i64().unwrap_or(0) > 0 { S::Hot } else { S::Dim },
                S::Plain,
            ];
            let mark = if status == "running" {
                Some(('*', S::AccentBold))
            } else if id > seen_max {
                Some(('+', S::AccentBold))
            } else {
                None
            };
            Some(Row { key: id.to_string(), cells, styles, mark, raw: r.clone() })
        })
        .collect();
    Rows::new(rows, t.more)
}

// -------------------------------------------------------------------------------- remarks

pub const REMARK_COLS: &[Column] = &[
    Column::new("kind", 6, 8),
    Column::new("pass", 8, 18),
    Column::new("function", 8, 24).prio(1),
    Column::new("location", 8, 20).prio(2).keep_end(),
    Column::new("name", 8, 24).prio(3),
    Column::new("message", 24, 400).flex(),
];

pub fn remark_rows(t: &Table, short: &Short, filter: &str) -> Rows {
    let needle = filter.to_lowercase();
    // The same remark can be reported more than once; number the repeats so every row
    // has its own identity and the selection does not jump between them on refresh.
    let mut repeats: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let rows = t
        .rows
        .iter()
        .filter_map(|r| {
            let cells = vec![
                shown(cell(t, r, "kind")),
                shown(cell(t, r, "pass")),
                shown(cell(t, r, "function")),
                short.path(&shown(cell(t, r, "loc"))),
                shown(cell(t, r, "name")),
                short.path(&shown(cell(t, r, "message"))),
            ];
            if !needle.is_empty() && !cells.iter().any(|c| c.to_lowercase().contains(&needle)) {
                return None;
            }
            let kind = style_cell("kind", cell(t, r, "kind"));
            let styles = vec![kind, S::Plain, S::Plain, S::Plain, S::Dim, S::Plain];
            let base = cells.join("\u{1f}");
            let nth = repeats.entry(base.clone()).or_insert(0);
            *nth += 1;
            Some(Row { key: format!("{base}\u{1f}{nth}"), cells, styles, mark: None, raw: r.clone() })
        })
        .collect();
    Rows::new(rows, t.more)
}

// -------------------------------------------------------------------------------- structs

pub const STRUCT_COLS: &[Column] = &[
    Column::new("name", 16, 48).flex(),
    Column::new("kind", 5, 6).prio(3),
    Column::new("size", 4, 8).right(),
    Column::new("align", 5, 5).right().prio(2),
    Column::new("pad", 3, 6).right(),
    Column::new("waste", 5, 5).right().prio(1),
    Column::new("fields", 6, 6).right().prio(2),
    Column::new("location", 8, 28).prio(1).keep_end(),
];

pub fn struct_rows(t: &Table, short: &Short) -> Rows {
    let rows = t
        .rows
        .iter()
        .map(|r| {
            let size = cell(t, r, "size").as_i64().unwrap_or(0);
            let pad = cell(t, r, "pad").as_i64();
            let waste = match pad {
                Some(p) if size > 0 => format!("{}%", (p.saturating_mul(100).saturating_add(size / 2)) / size),
                _ => "-".to_string(),
            };
            let pad_style = style_cell("pad", cell(t, r, "pad"));
            let cells = vec![
                shown(cell(t, r, "name")),
                shown(cell(t, r, "kind")),
                size.to_string(),
                shown(cell(t, r, "align")),
                shown(cell(t, r, "pad")),
                waste,
                shown(cell(t, r, "fields")),
                short.path(&shown(cell(t, r, "loc"))),
            ];
            let styles = vec![S::Plain, S::Dim, S::Plain, S::Dim, pad_style, pad_style, S::Dim, S::Plain];
            Row { key: format!("{}\u{1f}{size}", cells[0]), cells, styles, mark: None, raw: r.clone() }
        })
        .collect();
    Rows::new(rows, t.more)
}
