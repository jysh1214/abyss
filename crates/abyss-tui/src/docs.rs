//! Detail documents: a finding with its stacks, a run, a struct layout, the facts of a
//! function, a remark. Each has a loader (named queries from `abyss_db::views`) and a
//! builder that lays the loaded tables out as pane lines for a given width.

use crate::lists::{style_cell, Short};
use crate::pane::{plain, span, Action, Doc, Line, TableStyle};
use crate::queries;
use crate::text;
use crate::theme::S;
use abyss_db::views::{self, FunctionRef, Scope};
use abyss_db::{Cell, Db, Table};
use anyhow::Result;

fn cell<'a>(t: &'a Table, row: &'a [Cell], name: &str) -> &'a Cell {
    t.col(name).and_then(|i| row.get(i)).unwrap_or(&Cell::Null)
}

fn opt_text(c: &Cell) -> Option<String> {
    match c {
        Cell::Null => None,
        other => Some(other.show()),
    }
}

/// A table with only the named columns of `t`, in that order.
fn select(t: &Table, names: &[&str]) -> Table {
    let idx: Vec<Option<usize>> = names.iter().map(|n| t.col(n)).collect();
    Table {
        cols: names.iter().map(|n| n.to_string()).collect(),
        rows: t
            .rows
            .iter()
            .map(|r| idx.iter().map(|i| i.and_then(|i| r.get(i)).cloned().unwrap_or(Cell::Null)).collect())
            .collect(),
        more: t.more,
    }
}

/// The action a generic table row offers, from the columns it has.
fn row_action(table: &Table, row: &[Cell], current: Option<&FunctionRef>) -> Option<Action> {
    let get = |name: &str| opt_text(cell(table, row, name));
    let function = ["caller", "callee", "function", "in_function"]
        .iter()
        .find_map(|n| get(n))
        .filter(|f| !f.starts_with('(') && !f.starts_with('['));
    for name in ["loc", "call_site", "first_site", "called_at", "defined_at"] {
        if let Some(loc) = get(name) {
            if let Some((file, line)) = text::split_loc(&loc) {
                return Some(Action::Location {
                    function: function.or_else(|| current.map(|f| f.name.clone())),
                    file: Some(file.to_string()),
                    line: Some(line),
                });
            }
        }
    }
    if let Some(name) = function {
        return Some(Action::Function { label: name.clone(), spec: name, variant: None, profile: None });
    }
    if let (Some(line), Some(f)) = (cell(table, row, "line").as_i64(), current) {
        if let Some(file) = &f.file {
            return Some(Action::Location { function: Some(f.name.clone()), file: Some(file.clone()), line: Some(line) });
        }
    }
    None
}

// ------------------------------------------------------------------------------- findings

pub struct FindingData {
    pub id: i64,
    pub header: Table,
    pub frames: Table,
}

pub fn load_finding(db: &Db, id: i64) -> Result<FindingData> {
    Ok(FindingData {
        id,
        header: views::finding_header(id).all(db)?,
        frames: views::finding_frames(id).page(db, 2000, 0)?,
    })
}

/// How one stack role is shown: the marker in front of its frames, its colour and what
/// the title says. Roles must be told apart without colour, hence the markers.
fn role_look(role: &str) -> (&'static str, S, &'static str) {
    match role {
        "access" => ("!", S::Error, "where the bad access happened"),
        "crash" => ("!", S::Error, "where it crashed"),
        "hang" => ("~", S::Warning, "where it was when interrupted"),
        "allocated" => ("+", S::Accent, "where the memory was allocated"),
        "freed" => ("-", S::Warning, "where the memory was freed"),
        "path" => (">", S::Plain, "analyzer path, in order"),
        "note" => (">", S::Plain, "what the finding rests on"),
        "locals" => ("=", S::Dim, "local variables at the report"),
        "frame" => ("#", S::Plain, "frame that owns the stack memory"),
        _ => ("·", S::Plain, ""),
    }
}

pub fn finding_doc(data: &FindingData, width: usize, short: &Short, seen: Option<(String, i64)>) -> Vec<Line> {
    let mut d = Doc::new(width);
    let Some(h) = data.header.rows.first() else {
        d.push(Line::styled(format!(" finding {} is no longer in the report", data.id), S::Warning));
        return d.lines;
    };
    let t = &data.header;
    let sev = cell(t, h, "severity").show();
    let sev_style = style_cell("severity", cell(t, h, "severity"));
    d.line(vec![
        plain(" "),
        span(format!("finding {}", data.id), S::Bold),
        plain("  "),
        span(sev, sev_style),
        plain("  "),
        span(cell(t, h, "facet").show(), S::Bold),
        plain("  "),
        span(text::flat(&cell(t, h, "rule").show()), sev_style),
    ]);
    let function = opt_text(cell(t, h, "function"));
    let loc = opt_text(cell(t, h, "loc"));
    let at = loc.as_deref().and_then(text::split_loc);
    let place = match (&function, &loc) {
        (Some(f), Some(l)) => format!("{f}  {}", short.path(l)),
        (Some(f), None) => f.clone(),
        (None, Some(l)) => short.path(l),
        (None, None) => "no source location recorded".to_string(),
    };
    let action = (function.is_some() || at.is_some()).then(|| Action::Location {
        function: function.clone(),
        file: at.map(|(f, _)| f.to_string()),
        line: at.map(|(_, l)| l),
    });
    d.kv("where", 7, &place, if action.is_some() { S::Plain } else { S::Dim }, action);
    let mut origin = cell(t, h, "variant").show();
    if let Some((variants, n)) = seen {
        if n > 1 {
            origin = format!("{origin}  (reported {n} times; variants: {variants})");
        }
    }
    d.kv("variant", 7, &origin, S::Plain, None);
    if let Some(run) = cell(t, h, "run").as_i64() {
        d.kv("run", 7, &run.to_string(), S::Plain, Some(Action::Run(run)));
    }
    d.blank();
    d.para(1, &short.path(&cell(t, h, "message").show()), S::Plain, None);

    // Facet-specific detail, stored as JSON: lists of lines become sections.
    if let Some(detail) = opt_text(cell(t, h, "detail")) {
        match serde_json::from_str::<serde_json::Value>(&detail) {
            Ok(serde_json::Value::Object(map)) => {
                for (key, value) in map {
                    match value {
                        serde_json::Value::Array(items) => {
                            d.heading(&key, S::Bold);
                            for item in items {
                                let line = match item {
                                    serde_json::Value::String(s) => s,
                                    other => other.to_string(),
                                };
                                d.para(1, &short.path(&line), S::Plain, None);
                            }
                        }
                        serde_json::Value::String(s) => d.kv(&key, key.len().max(7), &short.path(&s), S::Plain, None),
                        other => d.kv(&key, key.len().max(7), &other.to_string(), S::Plain, None),
                    }
                }
            }
            _ => {
                d.heading("detail", S::Bold);
                d.para(1, &detail, S::Plain, None);
            }
        }
    }

    // Stacks: consecutive frames with the same role form one section.
    let f = &data.frames;
    let mut start = 0usize;
    while start < f.rows.len() {
        let role = cell(f, &f.rows[start], "stack").show();
        let mut end = start;
        while end < f.rows.len() && cell(f, &f.rows[end], "stack").show() == role {
            end += 1;
        }
        stack_section(&mut d, f, &f.rows[start..end], &role, short);
        start = end;
    }
    if f.rows.is_empty() {
        d.blank();
        d.push(Line::styled(" no stacks recorded for this finding", S::Dim));
    }
    if f.more > 0 {
        d.push(Line::styled(format!(" … {} more frames not loaded", f.more), S::Warning));
    }
    d.lines
}

fn stack_section(d: &mut Doc, f: &Table, rows: &[Vec<Cell>], role: &str, short: &Short) {
    let (mark, style, what) = role_look(role);
    let unit = match (role, rows.len()) {
        ("path", 1) => "step",
        ("path", _) => "steps",
        ("note", 1) => "line",
        ("note", _) => "lines",
        ("locals", 1) => "value",
        ("locals", _) => "values",
        (_, 1) => "frame",
        _ => "frames",
    };
    let title = if what.is_empty() { format!("{mark} {role}") } else { format!("{mark} {role}: {what}") };
    d.heading(&format!("{title} ({} {unit})", rows.len()), if style == S::Dim { S::Bold } else { style });

    struct Frame {
        idx: String,
        function: Option<String>,
        loc: String,
        at: Option<(String, i64)>,
        addr: Option<String>,
        note: Option<String>,
        user: bool,
    }
    let frames: Vec<Frame> = rows
        .iter()
        .map(|r| {
            let raw_loc = opt_text(cell(f, r, "loc"));
            let at = raw_loc.as_deref().and_then(text::split_loc).map(|(p, l)| (p.to_string(), l));
            let loc = raw_loc.as_deref().map(|l| short.path(l)).unwrap_or_default();
            // Frames in the project's own sources are the ones to read; the rest is dimmed.
            let user = raw_loc.as_deref().is_some_and(|l| at.is_some() && short.path(l) != l);
            Frame {
                idx: cell(f, r, "#").show(),
                function: opt_text(cell(f, r, "function")),
                loc,
                at,
                addr: opt_text(cell(f, r, "addr")),
                note: opt_text(cell(f, r, "note")),
                user,
            }
        })
        .collect();
    let fw = frames.iter().map(|x| text::width(x.function.as_deref().unwrap_or("?"))).max().unwrap_or(1).min(32);
    let lw = frames.iter().map(|x| text::width(&x.loc)).max().unwrap_or(0).min(36);
    let action_of = |x: &Frame| -> Option<Action> {
        (x.function.is_some() || x.at.is_some()).then(|| Action::Location {
            function: x.function.clone(),
            file: x.at.as_ref().map(|(p, _)| p.clone()),
            line: x.at.as_ref().map(|(_, l)| *l),
        })
    };

    if role == "locals" {
        // One heading per frame, then its variables: `name = value`.
        let mut last: Option<(Option<String>, String)> = None;
        for x in &frames {
            let group = (x.function.clone(), x.loc.clone());
            if last.as_ref() != Some(&group) {
                d.push(
                    Line::new(vec![
                        span(format!(" {mark} "), S::Dim),
                        span(x.function.clone().unwrap_or_else(|| "?".into()), S::Bold),
                        plain("  "),
                        span(x.loc.clone(), S::Plain),
                    ])
                    .with_action(action_of(x)),
                );
                last = Some(group);
            }
            let note = text::flat(x.note.as_deref().unwrap_or(""));
            let (name, value) = note.split_once(" = ").unwrap_or((note.as_str(), ""));
            let value_style = if value.contains("optimized out") { S::Dim } else { S::Plain };
            d.push(
                Line::new(vec![
                    span(format!(" {mark}     "), S::Dim),
                    span(name.to_string(), S::Accent),
                    span(if value.is_empty() { String::new() } else { " = ".to_string() }, S::Dim),
                    span(value.to_string(), value_style),
                ])
                .with_action(action_of(x)),
            );
        }
        return;
    }

    let iw = frames.iter().map(|x| x.idx.len()).max().unwrap_or(1);
    for x in &frames {
        let base = if x.user { S::Plain } else { S::Dim };
        let function = text::ellipsis(x.function.as_deref().unwrap_or("?"), fw);
        let loc = text::ellipsis_left(&x.loc, lw);
        let mut spans = vec![
            span(format!(" {mark} "), style),
            span(format!("#{:<iw$}  ", x.idx), S::Dim),
            span(format!("{function:<fw$}"), if x.user { S::Bold } else { S::Dim }),
            plain("  "),
            span(format!("{loc:<lw$}"), base),
        ];
        let used: usize = 3 + 1 + iw + 2 + fw + 2 + lw;
        let mut extra: Vec<String> = Vec::new();
        if let Some(note) = &x.note {
            // Analyzer path notes are the content of a path; wrap them under themselves.
            let room = d.width.saturating_sub(used + 3);
            let note = text::flat(note);
            if room >= 20 {
                let mut parts = text::wrap(&note, room).into_iter();
                spans.push(plain("  "));
                spans.push(span(parts.next().unwrap_or_default(), S::Plain));
                extra.extend(parts);
            } else {
                spans.push(plain("  "));
                spans.push(span(note, S::Plain));
            }
        } else if let Some(addr) = &x.addr {
            spans.push(plain("  "));
            spans.push(span(addr.clone(), S::Dim));
        }
        let action = action_of(x);
        d.push(Line::new(spans).with_action(action.clone()));
        for part in extra {
            d.push(Line::new(vec![plain(" ".repeat(used + 2)), span(part, S::Plain)]).with_action(action.clone()));
        }
    }
}

// ----------------------------------------------------------------------------------- runs

pub struct ProbeData {
    pub id: i64,
    pub location: String,
    pub exprs: Vec<String>,
    pub hits: i64,
    pub truncated: bool,
    pub rows: Table,
}

pub struct RunData {
    pub id: i64,
    pub header: Table,
    pub stdout: String,
    pub stderr: String,
    pub findings: Table,
    pub probes: Vec<ProbeData>,
    /// `prof_top` or `prof_top_inlined`, per `inlined`.
    pub top: Table,
    pub inlined: bool,
    pub modules: Table,
}

impl RunData {
    pub fn variant(&self) -> Option<String> {
        self.header.rows.first().and_then(|h| opt_text(cell(&self.header, h, "variant")))
    }
}

pub fn load_run(db: &Db, scope: &Scope, id: i64, inlined: bool) -> Result<RunData> {
    let header = views::run_header(id).all(db)?;
    let output = queries::run_output(id).all(db)?;
    let (stdout, stderr) = match output.rows.first() {
        Some(r) => (opt_text(&r[0]).unwrap_or_default(), opt_text(&r[1]).unwrap_or_default()),
        None => (String::new(), String::new()),
    };
    let findings = views::findings(scope, None, None, None, Some(id)).page(db, 200, 0)?;
    let mut probes = Vec::new();
    let probe_table = views::probes(id).page(db, 100, 0)?;
    for r in &probe_table.rows {
        let probe_id = cell(&probe_table, r, "id").as_i64().unwrap_or(0);
        probes.push(ProbeData {
            id: probe_id,
            location: cell(&probe_table, r, "location").show(),
            exprs: text::json_list(&cell(&probe_table, r, "exprs").show()),
            hits: cell(&probe_table, r, "hits").as_i64().unwrap_or(0),
            truncated: cell(&probe_table, r, "truncated").as_i64().unwrap_or(0) != 0,
            rows: views::probe_hits(probe_id).page(db, 500, 0)?,
        });
    }
    let top = if inlined { views::prof_top_inlined(id) } else { views::prof_top(id) }.page(db, 200, 0)?;
    let modules = views::run_modules(id).page(db, 200, 0)?;
    Ok(RunData { id, header, stdout, stderr, findings, probes, top, inlined, modules })
}

/// A bar of `width` cells for a percentage, in eighths of a cell.
fn bar(pct: f64, width: usize) -> String {
    const PARTS: [&str; 8] = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
    let eighths = ((pct.clamp(0.0, 100.0) / 100.0) * (width * 8) as f64).round() as usize;
    let mut s = "█".repeat(eighths / 8);
    s.push_str(PARTS[eighths % 8]);
    s
}

pub fn run_doc(data: &RunData, width: usize, short: &Short, samples: Option<i64>) -> Vec<Line> {
    let mut d = Doc::new(width);
    let t = &data.header;
    let Some(h) = t.rows.first() else {
        d.push(Line::styled(format!(" run {} is no longer in the report", data.id), S::Warning));
        return d.lines;
    };
    let status = cell(t, h, "status").show();
    let mut head = vec![
        plain(" "),
        span(format!("run {}", data.id), S::Bold),
        plain("  "),
        span(cell(t, h, "kind").show(), S::Plain),
        plain("  "),
        span(status.clone(), style_cell("status", cell(t, h, "status"))),
    ];
    if let Some(sig) = opt_text(cell(t, h, "signal")) {
        head.push(plain("  "));
        head.push(span(sig, S::Error));
    }
    if let Some(code) = cell(t, h, "exit").as_i64() {
        head.push(plain("  "));
        head.push(span(format!("exit {code}"), if code == 0 { S::Plain } else { S::Warning }));
    }
    if let Some(ms) = cell(t, h, "ms").as_i64() {
        head.push(plain("  "));
        head.push(span(format!("{ms} ms"), S::Dim));
    }
    d.line(head);
    d.kv("variant", 7, &cell(t, h, "variant").show(), S::Plain, None);
    d.kv("started", 7, &cell(t, h, "started").show(), S::Plain, None);
    d.kv("command", 7, &short.path(&text::command_line(&cell(t, h, "argv").show())), S::Plain, None);
    if let Some(cwd) = opt_text(cell(t, h, "cwd")) {
        d.kv("cwd", 7, &cwd, S::Dim, None);
    }
    if let Some(note) = opt_text(cell(t, h, "note")) {
        d.kv("note", 7, &short.path(&note), S::Plain, None);
    }
    if status == "running" {
        d.kv("", 7, "still running; this view updates as results are recorded", S::Accent, None);
    }

    for (name, body) in [("stdout", &data.stdout), ("stderr", &data.stderr)] {
        if body.trim().is_empty() {
            continue;
        }
        d.heading(&format!("{name} (tail)"), S::Bold);
        for line in body.lines() {
            d.push(Line::new(vec![plain(" "), span(text::clean(line, 8), S::Plain)]));
        }
    }
    if data.stdout.trim().is_empty() && data.stderr.trim().is_empty() {
        d.blank();
        d.push(Line::styled(" no output captured (stdout and stderr tails are empty)", S::Dim));
    }

    // Sections with nothing in them are said in one line each, not given a heading.
    let mut absent: Vec<(&str, &str)> = Vec::new();
    if data.findings.is_empty() {
        absent.push(("findings", "none from this run"));
    }
    if data.probes.is_empty() {
        absent.push(("probes", "none set"));
    }
    if data.top.is_empty() {
        absent.push(("profile", "no samples recorded (profiles come from `abyss prof record`)"));
    }
    if !absent.is_empty() {
        d.blank();
        for (what, why) in &absent {
            d.kv(what, 8, why, S::Dim, None);
        }
    }

    if !data.findings.is_empty() {
        d.heading(&format!("findings from this run ({})", data.findings.rows.len() + data.findings.more), S::Bold);
        let sub = select(&data.findings, &["id", "sev", "facet", "rule", "function", "loc", "message"]);
        d.table(
            &sub,
            &TableStyle {
                indent: 1,
                max_cell: 32,
                style: &|col, c, row| match col {
                    "rule" => style_cell("sev", row.get(1).unwrap_or(&Cell::Null)),
                    "facet" => S::Bold,
                    "id" => S::Dim,
                    _ => style_cell(col, c),
                },
                action: &|_, row| row.first().and_then(|c| c.as_i64()).map(Action::Finding),
                short: &|s| short.path(s),
            },
        );
    }

    for p in &data.probes {
        let hits = match (p.hits, p.truncated) {
            (0, _) => "never hit".to_string(),
            (n, false) => format!("{n} hits"),
            (n, true) => format!("{n} hits, recording stopped at the hit limit"),
        };
        d.heading(&format!("probe {} at {}: {hits}", p.id, short.path(&p.location)), S::Bold);
        if p.rows.is_empty() {
            if p.hits == 0 {
                d.push(Line::styled(" the location was not reached (or could not be resolved)", S::Dim));
            }
            continue;
        }
        if p.exprs.is_empty() {
            d.push(Line::styled(" no expressions recorded; hit count only", S::Dim));
            continue;
        }
        let mut cols = vec!["hit".to_string(), "thread".to_string()];
        cols.extend(p.exprs.iter().map(|e| text::flat(e)));
        let n = cols.len();
        let rows = p
            .rows
            .rows
            .iter()
            .map(|r| {
                let mut out = vec![r.first().cloned().unwrap_or(Cell::Null), r.get(1).cloned().unwrap_or(Cell::Null)];
                let vals = text::json_list(&r.get(2).map(|c| c.show()).unwrap_or_default());
                for i in 0..n - 2 {
                    out.push(match vals.get(i) {
                        // Numbers line up to the right, like the values they are.
                        Some(v) => match v.parse::<i64>() {
                            Ok(n) => Cell::Int(n),
                            Err(_) => Cell::Text(v.clone()),
                        },
                        None => Cell::Null,
                    });
                }
                out
            })
            .collect();
        let table = Table { cols, rows, more: p.rows.more };
        d.table(
            &table,
            &TableStyle {
                indent: 1,
                max_cell: 28,
                style: &|col, c, _| if matches!(col, "hit" | "thread") || matches!(c, Cell::Null) { S::Dim } else { S::Plain },
                action: &|_, _| None,
                short: &|s| s.to_string(),
            },
        );
    }

    if !data.top.is_empty() {
        let total = samples.map(|n| format!(", {n} samples")).unwrap_or_default();
        let title = if data.inlined {
            format!("profile: self time by function as written (inlined code split out){total}")
        } else {
            format!("profile: top functions by self time{total}")
        };
        d.heading(&title, S::Bold);
        let variant = data.variant();
        let mut table = data.top.clone();
        let pct_col = table.col("self_pct").unwrap_or(0);
        table.cols.insert(pct_col + 1, String::new());
        for r in &mut table.rows {
            let pct = match r.get(pct_col) {
                Some(Cell::Real(v)) => *v,
                Some(Cell::Int(v)) => *v as f64,
                _ => 0.0,
            };
            r.insert((pct_col + 1).min(r.len()), Cell::Text(format!("{:<8}", bar(pct, 8))));
        }
        d.table(
            &table,
            &TableStyle {
                indent: 1,
                max_cell: 48,
                style: &|col, c, _| match col {
                    "" => S::Hot,
                    "function" => S::Plain,
                    "where_it_runs" => S::Dim,
                    _ => style_cell(col, c),
                },
                action: &|t, row| {
                    let name = opt_text(cell(t, row, "function"))?;
                    if name.starts_with('[') {
                        return None;
                    }
                    Some(Action::Function { label: name.clone(), spec: name, variant: variant.clone(), profile: Some(data.id) })
                },
                short: &|s| short.path(s),
            },
        );
        d.push(Line::styled(
            if data.inlined { " i: back to plain self/total time" } else { " i: credit inlined code to the function it was written in" },
            S::Dim,
        ));
    }

    if !data.modules.is_empty() {
        d.heading(&format!("modules loaded ({})", data.modules.rows.len() + data.modules.more), S::Bold);
        d.table(
            &data.modules,
            &TableStyle {
                indent: 1,
                max_cell: 60,
                style: &|col, c, _| style_cell(col, c),
                action: &|_, _| None,
                short: &|s| short.path(s),
            },
        );
    }
    d.lines
}

// -------------------------------------------------------------------------------- structs

pub struct StructData {
    pub name: String,
    /// The row of `views::records` for this struct, if it still exists.
    pub header: Option<(Table, Vec<Cell>)>,
    pub fields: Table,
}

pub fn load_struct(db: &Db, scope: &Scope, name: &str) -> Result<StructData> {
    let list = views::records(scope, Some(name)).page(db, 200, 0)?;
    let row = list.rows.iter().find(|r| r.first().is_some_and(|c| c.show() == name)).cloned();
    let fields = views::record_fields(scope, name).page(db, 4000, 0)?;
    Ok(StructData { name: name.to_string(), header: row.map(|r| (Table { rows: Vec::new(), ..list }, r)), fields })
}

struct FieldBits {
    offset: u64,
    size: u64,
    name: String,
    ty: String,
    bitfield: bool,
}

fn field_bits(t: &Table, r: &[Cell]) -> FieldBits {
    // Sizes come from the report; arithmetic on them saturates instead of trusting them.
    let offset = (cell(t, r, "offset").as_i64().unwrap_or(0).max(0) as u64).saturating_mul(8);
    let size = (cell(t, r, "size").as_i64().unwrap_or(0).max(0) as u64).saturating_mul(8);
    let bits = cell(t, r, "bits").show();
    // Bit-fields carry their exact position as `bit <offset>+<size>`.
    let exact = bits
        .strip_prefix("bit ")
        .and_then(|b| b.split_once('+'))
        .and_then(|(o, s)| Some((o.trim().parse::<u64>().ok()?, s.trim().parse::<u64>().ok()?)));
    let (offset, size, bitfield) = match exact {
        Some((o, s)) => (o, s, true),
        None => (offset, size, false),
    };
    FieldBits { offset, size, name: text::flat(&cell(t, r, "name").show()), ty: text::flat(&cell(t, r, "type").show()), bitfield }
}

fn bit_amount(bits: u64) -> String {
    if bits.is_multiple_of(8) {
        let n = bits / 8;
        format!("{n} byte{}", if n == 1 { "" } else { "s" })
    } else {
        format!("{bits} bits")
    }
}

pub fn struct_doc(data: &StructData, width: usize, short: &Short) -> Vec<Line> {
    let mut d = Doc::new(width);
    let (kind, size, align, pad, loc) = match &data.header {
        Some((t, r)) => (
            cell(t, r, "kind").show(),
            cell(t, r, "size").as_i64().unwrap_or(0).max(0) as u64,
            cell(t, r, "align").as_i64(),
            cell(t, r, "pad").as_i64(),
            opt_text(cell(t, r, "loc")),
        ),
        None => ("struct".to_string(), 0, None, None, None),
    };
    if data.header.is_none() && data.fields.is_empty() {
        d.push(Line::styled(format!(" no struct named `{}` in this variant", data.name), S::Warning));
        d.push(Line::styled(" struct layouts are recorded by the compiler plugin, per variant", S::Dim));
        return d.lines;
    }
    let at = loc.as_deref().and_then(text::split_loc);
    let mut head = vec![plain(" "), span(format!("{kind} {}", data.name), S::Bold), plain("  "), plain(format!("{size} bytes"))];
    if let Some(a) = align {
        head.push(span(format!(", align {a}"), S::Plain));
    }
    if let Some(l) = &loc {
        head.push(plain("  "));
        head.push(span(short.path(l), S::Dim));
    }
    d.push(Line::new(head).with_action(at.map(|(f, l)| Action::Location {
        function: None,
        file: Some(f.to_string()),
        line: Some(l),
    })));

    let fields: Vec<FieldBits> = data.fields.rows.iter().map(|r| field_bits(&data.fields, r)).collect();
    let is_union = kind == "union";

    // Rows: fields in declaration order with the gaps between them made explicit.
    enum Item<'a> {
        Field(&'a FieldBits),
        Hole { offset: u64, size: u64, tail: bool },
    }
    let mut items: Vec<Item> = Vec::new();
    let mut end = 0u64;
    let mut holes = 0usize;
    let mut hole_bits = 0u64;
    for f in &fields {
        if !is_union && f.offset > end {
            items.push(Item::Hole { offset: end, size: f.offset - end, tail: false });
            holes += 1;
            hole_bits = hole_bits.saturating_add(f.offset - end);
        }
        items.push(Item::Field(f));
        end = end.max(f.offset.saturating_add(f.size));
    }
    let size_bits = size.saturating_mul(8);
    if size_bits > end && !fields.is_empty() {
        items.push(Item::Hole { offset: end, size: size_bits - end, tail: true });
        holes += 1;
        hole_bits = hole_bits.saturating_add(size_bits - end);
    }

    let summary = match pad {
        Some(0) if holes == 0 => (" no padding".to_string(), S::Dim),
        Some(p) if size > 0 => (
            format!(
                " padding {p} bytes ({}% of the struct) in {holes} hole{}",
                ((p.max(0) as u64).saturating_mul(100).saturating_add(size / 2)) / size,
                if holes == 1 { "" } else { "s" }
            ),
            S::Warning,
        ),
        _ if holes > 0 => (format!(" {} of holes between fields", bit_amount(hole_bits)), S::Warning),
        _ => (" padding not computed for this type".to_string(), S::Dim),
    };
    d.push(Line::styled(summary.0, summary.1));
    if fields.is_empty() {
        d.blank();
        d.push(Line::styled(" no fields recorded", S::Dim));
        return d.lines;
    }
    if data.fields.more > 0 {
        d.push(Line::styled(format!(" … {} more fields not loaded", data.fields.more), S::Warning));
    }

    d.blank();
    let nw = fields.iter().map(|f| text::width(&f.name)).max().unwrap_or(5).clamp(9, 32);
    d.push(Line::new(vec![span(format!(" {:>6}  {:>5}  {:<nw$}  type", "offset", "size", "field"), S::Dim)]));
    for item in &items {
        match item {
            Item::Field(f) => {
                let (off, sz) = if f.bitfield {
                    (format!("{}.{}", f.offset / 8, f.offset % 8), format!("{}b", f.size))
                } else {
                    ((f.offset / 8).to_string(), (f.size / 8).to_string())
                };
                let name = text::ellipsis(&f.name, nw);
                d.push(Line::new(vec![
                    span(format!(" {off:>6}  {sz:>5}  "), S::Plain),
                    span(format!("{name:<nw$}"), S::Bold),
                    plain("  "),
                    span(f.ty.clone(), S::Plain),
                ]));
            }
            Item::Hole { offset, size, tail } => {
                let (off, sz) = if offset % 8 == 0 && size % 8 == 0 {
                    ((offset / 8).to_string(), (size / 8).to_string())
                } else {
                    (format!("{}.{}", offset / 8, offset % 8), format!("{size}b"))
                };
                let shade = "░".repeat((size.saturating_add(7) / 8).clamp(1, nw as u64) as usize);
                let what = if *tail { "tail padding" } else { "hole" };
                d.push(Line::new(vec![
                    span(format!(" {off:>6}  {sz:>5}  "), S::Warning),
                    span(format!("{shade:<nw$}"), S::Warning),
                    plain("  "),
                    span(format!("{what}: {} unused", bit_amount(*size)), S::Warning),
                ]));
            }
        }
    }

    // Byte map: one character per byte, a letter per field, `·` for padding.
    if !is_union && size > 0 && size <= 1024 {
        let mut map: Vec<char> = vec!['·'; size as usize];
        let mut previous = ' ';
        for f in &fields {
            let mut letter = f.name.chars().find(|c| c.is_alphanumeric()).unwrap_or('?');
            if letter == previous {
                // Neighbours with the same initial alternate case so the boundary shows.
                letter = if letter.is_lowercase() { letter.to_ascii_uppercase() } else { letter.to_ascii_lowercase() };
            }
            previous = letter;
            let first = (f.offset / 8).min(size) as usize;
            let last = (f.offset.saturating_add(f.size).saturating_add(7) / 8).min(size) as usize;
            for slot in map.iter_mut().take(last.min(size as usize)).skip(first) {
                *slot = letter;
            }
        }
        let groups = if width >= 90 { 8 } else if width >= 54 { 4 } else { 2 };
        d.heading(&format!("byte map ({} bytes per row, · = padding)", groups * 8), S::Bold);
        for (row, chunk) in map.chunks(groups * 8).enumerate() {
            let mut spans = vec![span(format!(" {:>6}  ", row * groups * 8), S::Dim)];
            for group in chunk.chunks(8) {
                let s: String = group.iter().collect();
                // Split so padding can be coloured apart from field bytes.
                let mut run = String::new();
                let mut run_pad = false;
                for ch in s.chars() {
                    let is_pad = ch == '·';
                    if !run.is_empty() && is_pad != run_pad {
                        spans.push(span(std::mem::take(&mut run), if run_pad { S::Warning } else { S::Plain }));
                    }
                    run_pad = is_pad;
                    run.push(ch);
                }
                if !run.is_empty() {
                    spans.push(span(run, if run_pad { S::Warning } else { S::Plain }));
                }
                spans.push(plain(" "));
            }
            d.push(Line::new(spans));
        }
    }
    d.lines
}

// ---------------------------------------------------------------------------------- facts

/// The sections of `views::function_facts` as a document.
pub fn facts_doc(sections: &[(String, Table)], width: usize, short: &Short, function: &FunctionRef) -> Vec<Line> {
    let mut d = Doc::new(width);
    if sections.is_empty() {
        d.push(Line::styled(" nothing recorded for this function", S::Dim));
        return d.lines;
    }
    for (title, table) in sections {
        d.heading(title, S::Bold);
        let is_findings = title.starts_with("findings");
        let action = |t: &Table, row: &[Cell]| -> Option<Action> {
            if is_findings {
                return cell(t, row, "id").as_i64().map(Action::Finding);
            }
            row_action(t, row, Some(function))
        };
        if table.rows.len() == 1 && table.cols.len() >= 4 {
            // A single wide row reads better as key: value lines (as `abyss fn show` prints it).
            let row = &table.rows[0];
            let kw = table.cols.iter().map(|c| text::width(c)).max().unwrap_or(4);
            let act = action(table, row);
            for (col, value) in table.cols.iter().zip(row.iter()) {
                if matches!(value, Cell::Null) || value.as_str() == Some("") {
                    continue;
                }
                d.kv(col, kw, &short.path(&value.show()), style_cell(col, value), act.clone());
            }
        } else {
            d.table(
                table,
                &TableStyle {
                    indent: 1,
                    max_cell: (width / 3).clamp(16, 44),
                    style: &|col, c, _| style_cell(col, c),
                    action: &action,
                    short: &|s| short.path(s),
                },
            );
        }
    }
    d.lines
}

// -------------------------------------------------------------------------------- remarks

/// Preview of one remark row (`kind, pass, name, function, loc, message`) with the source
/// lines around it.
pub fn remark_doc(row: &[Cell], width: usize, short: &Short) -> Vec<Line> {
    let mut d = Doc::new(width);
    let get = |i: usize| row.get(i).cloned().unwrap_or(Cell::Null);
    let kind = get(0).show();
    d.line(vec![
        plain(" "),
        span(kind, style_cell("kind", &get(0))),
        plain("  "),
        span(text::flat(&get(1).show()), S::Bold),
        plain("  "),
        span(text::flat(&get(2).show()), S::Dim),
    ]);
    d.kv("function", 8, &get(3).show(), S::Plain, None);
    let loc = opt_text(&get(4));
    d.kv("location", 8, &loc.as_deref().map(|l| short.path(l)).unwrap_or_else(|| "not recorded".into()), S::Plain, None);
    d.blank();
    d.para(1, &short.path(&get(5).show()), S::Plain, None);
    if let Some((file, line)) = loc.as_deref().and_then(text::split_loc) {
        // The file itself, or the copy of it that travels with the report.
        let here = short.source(file).filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() < (64 << 20)));
        match here.and_then(|p| std::fs::read(p).ok()).map(|b| String::from_utf8_lossy(&b).into_owned()) {
            Some(body) => {
                d.heading(&format!("{}:{line}", short.path(file)), S::Bold);
                let first = (line - 4).max(1);
                for (n, src) in body.lines().enumerate().skip(first as usize - 1).take(9) {
                    let n = n as i64 + 1;
                    let here = n == line;
                    d.push(Line::new(vec![
                        span(format!(" {} {n:>5} │ ", if here { "▸" } else { " " }), if here { S::Warning } else { S::Dim }),
                        span(text::clean(src, 4), if here { S::Bold } else { S::Plain }),
                    ]));
                }
            }
            None => {
                d.blank();
                d.push(Line::styled(format!(" source file {} is not readable", short.path(file)), S::Dim));
            }
        }
    }
    d.lines
}
