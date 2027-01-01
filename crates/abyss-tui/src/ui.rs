//! Rendering of the application: header, view tabs, the active list or detail screen,
//! footer, help overlay. Layout adapts to the size it is given on every frame.

use crate::app::{App, View, REMARK_KINDS, SORTS};
use crate::docs;
use crate::draw::{self, draw_list, draw_pane, title_bar, Canvas, PaneLook};
use crate::function::Env;
use crate::lists;
use crate::pane::Line;
use crate::screens::Screen;
use crate::store::Health;
use crate::text;
use crate::theme::S;
use abyss_db::views;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;

/// Lists get a preview pane next to them from this width on.
const PREVIEW_MIN_WIDTH: u16 = 140;

const HELP: &[(&str, S)] = &[
    ("Everywhere", S::AccentBold),
    ("  q          quit                         ?      this help", S::Plain),
    ("  1-5        switch view                  r      re-read the report now", S::Plain),
    ("  v  V       next / previous variant      b  B   next / previous binary", S::Plain),
    ("  Esc        back (in a list: clear the filter)", S::Plain),
    ("", S::Plain),
    ("Lists", S::AccentBold),
    ("  ↑ ↓             move             PgUp PgDn  page        Home End  first / last", S::Plain),
    ("  Enter           open             /          filter as you type (Enter keeps, Esc drops)", S::Plain),
    ("  Tab  Shift-Tab  next / previous view (also → and ←)", S::Plain),
    ("  Functions   s S  sort key        a  library code on / off", S::Plain),
    ("  Findings    f F  facet", S::Plain),
    ("  Runs        a    all variants / current variant only", S::Plain),
    ("  Remarks     f F  kind: all, missed, passed, analysis", S::Plain),
    ("  Shift-↑ Shift-↓ scroll the preview pane (wide terminals)", S::Plain),
    ("", S::Plain),
    ("Details", S::AccentBold),
    ("  ↑ ↓ PgUp PgDn Home End  move     ← →  scroll sideways (Home also returns to the first column)", S::Plain),
    ("  Enter           follow the line: finding, function, run, source location, branch target", S::Plain),
    ("  ] [             next / previous line that Enter can follow", S::Plain),
    ("  /               find text in the pane (the cursor follows; Enter keeps, Esc returns)", S::Plain),
    ("  n N             next / previous match", S::Plain),
    ("  Function    Tab Shift-Tab  next / previous pane", S::Plain),
    ("              f s d p        facts, source, disassembly, pseudo-C", S::Plain),
    ("              < >            move the focused pane left / right (remembered)", S::Plain),
    ("              =              back to the default pane order", S::Plain),
    ("              Moving in source, disassembly or pseudo-C marks the lines of the", S::Plain),
    ("              other panes that are the same machine code, and scrolls them there.", S::Plain),
    ("  Run         i    profile by function as written (inlined code split out)", S::Plain),
    ("", S::Plain),
    ("Marks", S::AccentBold),
    ("  ▸  cursor                       ┃  same machine code as the cursor line", S::Plain),
    ("  +  new since you last left this list        *  still running", S::Plain),
    ("  !  source line has a finding    m  source line has a missed optimization", S::Plain),
    ("  ›  ‹  more text to the right / left         ▾  column the list is sorted by", S::Plain),
    ("  stacks   ! access, crash   + allocated   - freed   > analyzer path", S::Plain),
    ("           = locals          ~ hang        # frame owning the memory", S::Plain),
    ("", S::Plain),
    ("The report is re-read every two seconds while it changes; selection and scroll stay put.", S::Dim),
];

impl App {
    pub fn draw(&mut self, frame: &mut ratatui::Frame) {
        let area = frame.area();
        self.render(area, frame.buffer_mut());
    }

    pub(crate) fn render(&mut self, area: Rect, buf: &mut Buffer) {
        let mut c = Canvas { buf, theme: self.theme };
        if area.width < 20 || area.height < 5 {
            c.put_s(area.x, area.y, area.width, "abyss: terminal too small", S::Warning);
            return;
        }
        self.draw_header(&mut c, Rect::new(area.x, area.y, area.width, 1));
        self.draw_tabs(&mut c, Rect::new(area.x, area.y + 1, area.width, 1));
        let body = Rect::new(area.x, area.y + 2, area.width, area.height - 3);
        if self.scope.is_none() {
            self.draw_no_scope(&mut c, body);
        } else if self.stack.is_empty() {
            self.draw_list_view(&mut c, body);
        } else {
            self.draw_screen(&mut c, body);
        }
        self.draw_footer(&mut c, Rect::new(area.x, area.bottom() - 1, area.width, 1));
        if self.help.is_some() {
            self.draw_help(&mut c, area);
        }
    }

    fn draw_header(&mut self, c: &mut Canvas, area: Rect) {
        let (health, health_style) = match &self.store.health {
            Health::Live => ("● live", S::Dim),
            Health::Busy(_) => ("○ report busy", S::Warning),
            Health::Missing(_) => ("○ no report", S::Warning),
        };
        let health_w = text::width(health) as u16 + 1;
        let room = area.width.saturating_sub(health_w + 1);
        let project = self.project.root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into());
        let mut spans = vec![crate::pane::span(" abyss", S::AccentBold), crate::pane::span(format!("  {project}"), S::Bold)];
        let dim = |t: &str| crate::pane::span(t.to_string(), S::Dim);
        if let Some(scope) = &self.scope {
            spans.push(dim(" @ "));
            spans.push(crate::pane::plain(scope.revision.clone()));
            spans.push(dim("   variant "));
            spans.push(crate::pane::span(scope.variant.clone(), S::Bold));
            let at = self.variants.iter().position(|v| *v == scope.variant).map_or(1, |i| i + 1);
            spans.push(dim(&format!(" {at}/{} {}", self.variants.len().max(1), scope.target)));
            spans.push(dim("   binary "));
            match &self.binary {
                Some(binary) => {
                    let name = binary.path.rsplit('/').next().unwrap_or(&binary.path).to_string();
                    spans.push(crate::pane::span(name, S::Bold));
                    if self.binaries.len() > 1 {
                        let at = self.binaries.iter().position(|p| *p == binary.path).map_or(1, |i| i + 1);
                        spans.push(dim(&format!(" {at}/{}", self.binaries.len())));
                    }
                    if !self.binary_has_dwarf {
                        spans.push(crate::pane::span(" (no debug info)", S::Warning));
                    }
                }
                None => spans.push(crate::pane::span("none indexed", S::Warning)),
            }
        } else {
            spans.push(dim("   nothing to show yet"));
        }
        let (_, more) = c.spans(area.x, area.y, room, &spans, 0, None);
        if more {
            c.put_s(area.x + room.saturating_sub(1), area.y, 1, "…", S::Dim);
        }
        c.put_s(area.right().saturating_sub(health_w), area.y, health_w, health, health_style);
    }

    fn draw_tabs(&mut self, c: &mut Canvas, area: Rect) {
        let mut x = area.x + 1;
        for (i, view) in View::ALL.iter().enumerate() {
            let active = *view == self.view;
            let mut label = format!("{} {}", i + 1, view.title());
            let (count, fresh) = match view {
                View::Findings => (Some(self.findings.all.rows.len() + self.findings.all.more), self.findings.fresh),
                View::Runs => (Some(self.runs.all.rows.len() + self.runs.all.more), self.runs.fresh),
                _ => (None, 0),
            };
            if let (Some(n), true) = (count, self.scope.is_some()) {
                label.push_str(&format!(" {n}"));
            }
            let style = if active { S::AccentBold } else { S::Plain };
            let (open, close) = if active { ("[", "]") } else { (" ", " ") };
            x += c.put_s(x, area.y, area.right().saturating_sub(x), &format!("{open}{label}"), style);
            if fresh > 0 {
                // New since the list was last left: the count stands out on any tab.
                x += c.put_s(x, area.y, area.right().saturating_sub(x), &format!(" +{fresh}"), S::AccentBold);
            }
            x += c.put_s(x, area.y, area.right().saturating_sub(x), close, style);
            x += 1;
        }
        // Where the detail screens on top of the list lead back to.
        if !self.stack.is_empty() {
            let trail: Vec<String> = self
                .stack
                .iter()
                .map(|s| match s {
                    Screen::Doc(d) => d.title(),
                    Screen::Function(f) => f.f.display.clone(),
                    Screen::File(f) => f.file.rsplit('/').next().unwrap_or(&f.file).to_string(),
                })
                .collect();
            let trail = format!("› {}", trail.join(" › "));
            let room = area.right().saturating_sub(x + 1) as usize;
            if room >= 12 {
                c.put_s(x + 1, area.y, room as u16, &text::ellipsis_left(&trail, room), S::Dim);
            }
        }
    }

    fn draw_no_scope(&mut self, c: &mut Canvas, area: Rect) {
        let why = if self.scope_msg.is_empty() { "the report has no builds yet".to_string() } else { self.scope_msg.clone() };
        let lines = vec![
            (why, S::Warning),
            (String::new(), S::Plain),
            (format!("project: {}", self.project.root.display()), S::Plain),
            ("This view fills in by itself as soon as a build is recorded:".to_string(), S::Dim),
            ("    abyss build -- <your build command>".to_string(), S::Plain),
            ("    abyss build -V asan -- <your build command>".to_string(), S::Plain),
            (String::new(), S::Plain),
            ("q quits, r re-reads the report now.".to_string(), S::Dim),
        ];
        draw::message(c, area, &lines);
    }

    fn list_title(&self) -> String {
        let mut parts = vec![self.view.title().to_string()];
        match self.view {
            View::Functions => {
                parts.push(if self.fns.all_code { "all code".into() } else { "user code".into() });
                parts.push(format!("sort {}", SORTS[self.fns.sort % SORTS.len()].0));
            }
            View::Findings => parts.push(match &self.findings.facet {
                Some(f) => format!("facet {f}"),
                None => "all facets".into(),
            }),
            View::Runs => parts.push(match (&self.scope, self.runs.only_variant) {
                (Some(scope), true) => format!("variant {}", scope.variant),
                _ => "all variants".into(),
            }),
            View::Remarks => parts.push(match REMARK_KINDS[self.remarks.kind % REMARK_KINDS.len()] {
                Some(k) => format!("kind {k}"),
                None => "all kinds".into(),
            }),
            View::Structs => parts.push("most padding first".into()),
        }
        if !self.filter().is_empty() {
            parts.push(format!("filter \"{}\"", self.filter()));
        }
        parts.join(" · ")
    }

    /// Why the list is empty, as precisely as the state allows.
    fn empty_message(&self) -> Vec<(String, S)> {
        let filtered = !self.filter().is_empty();
        let no_match = |what: &str| vec![(format!("no {what} match \"{}\"", self.filter()), S::Warning), ("Esc clears the filter.".to_string(), S::Dim)];
        match self.view {
            View::Functions => {
                if self.binary.is_none() {
                    return vec![
                        (self.binary_msg.clone(), S::Warning),
                        (String::new(), S::Plain),
                        ("Findings, runs, remarks and structs of this variant are still available (2-5).".to_string(), S::Dim),
                    ];
                }
                if filtered {
                    return no_match("functions");
                }
                let mut lines = vec![("no functions to list".to_string(), S::Warning)];
                if !self.fns.all_code {
                    lines.push(("Only functions with a source location in the project are listed; a shows all code.".to_string(), S::Plain));
                }
                if !self.binary_has_dwarf {
                    lines.push(("This binary has no debug info, so no function has a source location.".to_string(), S::Dim));
                }
                lines
            }
            View::Findings => {
                if filtered || self.findings.facet.is_some() {
                    return vec![
                        ("no findings match the facet and filter".to_string(), S::Warning),
                        ("f cycles the facet, Esc clears the filter.".to_string(), S::Dim),
                    ];
                }
                vec![
                    ("no findings".to_string(), S::Plain),
                    ("Static findings come from a plain build; run-time findings from `abyss run`".to_string(), S::Dim),
                    ("(use -V asan for memory errors).".to_string(), S::Dim),
                ]
            }
            View::Runs => {
                if filtered {
                    return no_match("runs");
                }
                vec![
                    ("no runs recorded".to_string(), S::Plain),
                    ("abyss run -- <program> [args]            run under GDB, record crashes and sanitizer reports".to_string(), S::Dim),
                    ("abyss prof record -- <program> [args]    record a profile".to_string(), S::Dim),
                ]
            }
            View::Remarks => {
                if filtered {
                    return no_match("remarks");
                }
                vec![
                    ("no optimization remarks for this variant".to_string(), S::Plain),
                    ("They are recorded for plain variants (-fsave-optimization-record); v switches variant, f the kind.".to_string(), S::Dim),
                ]
            }
            View::Structs => {
                if filtered {
                    return no_match("structs");
                }
                vec![
                    ("no structs recorded for this variant".to_string(), S::Plain),
                    ("Struct layouts come from the compiler plugin during `abyss build`.".to_string(), S::Dim),
                ]
            }
        }
    }

    fn draw_list_view(&mut self, c: &mut Canvas, area: Rect) {
        if area.height < 2 {
            return;
        }
        let with_preview = area.width >= PREVIEW_MIN_WIDTH;
        let list_width = if with_preview { (area.width * 45 / 100).clamp(70, 110) } else { area.width };
        let len = self.rows().len();
        let more = self.rows().more;
        let sel = self.list_state().sel;
        let mut position = draw::position(sel, len);
        if more > 0 {
            position.push_str(&format!(" (+{more} not loaded; narrow with /)"));
        }
        let title = self.list_title();
        title_bar(c, Rect::new(area.x, area.y, list_width, 1), &title, &position, true);
        let list_area = Rect::new(area.x, area.y + 1, list_width, area.height - 1);
        if len == 0 {
            let lines = self.empty_message();
            draw::message(c, list_area, &lines);
        } else {
            match self.view {
                View::Functions => {
                    let sort = Some(SORTS[self.fns.sort % SORTS.len()].1);
                    draw_list(c, list_area, lists::FUNCTION_COLS, &self.fns.rows, &mut self.fns.state, sort)
                }
                View::Findings => draw_list(c, list_area, lists::FINDING_COLS, &self.findings.rows, &mut self.findings.state, None),
                View::Runs => draw_list(c, list_area, lists::RUN_COLS, &self.runs.rows, &mut self.runs.state, None),
                View::Remarks => draw_list(c, list_area, lists::REMARK_COLS, &self.remarks.rows, &mut self.remarks.state, None),
                View::Structs => draw_list(c, list_area, lists::STRUCT_COLS, &self.structs.rows, &mut self.structs.state, None),
            }
        }
        if with_preview {
            let x = area.x + list_width;
            for y in area.y..area.bottom() {
                c.put_s(x, y, 1, "│", S::Dim);
            }
            let rect = Rect::new(x + 1, area.y, area.width - list_width - 1, area.height);
            self.draw_preview(c, rect);
        }
    }

    /// The detail of the selected row, shown next to the list on wide terminals. It is the
    /// same document Enter opens, without a cursor.
    fn draw_preview(&mut self, c: &mut Canvas, area: Rect) {
        let sel = self.list_state().sel;
        let row = self.rows().rows.get(sel).cloned();
        let width = area.width as usize;
        let subject = format!("{:?}|{}", self.view, row.as_ref().map(|r| r.key.as_str()).unwrap_or(""));
        let key = format!("{subject}|{}|{width}", self.generation);
        let mut title = "Preview".to_string();
        let waiting = key != self.preview_key && self.hurried;
        if key != self.preview_key && !self.hurried {
            let same_subject = self.preview_key.starts_with(&format!("{subject}|"));
            let mut lines: Vec<Line> = Vec::new();
            let mut failed = None;
            if let (Some(row), Some(db), Some(scope)) = (&row, self.store.db(), &self.scope) {
                let inner = width.saturating_sub(1);
                let built: anyhow::Result<Vec<Line>> = (|| match self.view {
                    View::Functions => {
                        let Some(binary) = &self.binary else { return Ok(Vec::new()) };
                        let f = views::find_function(db, binary.id, row.cells.get(8).map(String::as_str).unwrap_or(""))?;
                        let facts = views::function_facts(db, scope, &f, 60)?;
                        Ok(docs::facts_doc(&facts.sections, inner, &self.short, &f))
                    }
                    View::Findings => {
                        let id = row.key.parse::<i64>().unwrap_or(0);
                        let seen = row.cells.get(7).and_then(|s| s.parse::<i64>().ok()).map(|n| (row.cells[6].clone(), n));
                        Ok(docs::finding_doc(&docs::load_finding(db, id)?, inner, &self.short, seen))
                    }
                    View::Runs => {
                        let id = row.key.parse::<i64>().unwrap_or(0);
                        let samples = row.cells.get(8).and_then(|s| s.parse::<i64>().ok());
                        Ok(docs::run_doc(&docs::load_run(db, scope, id, false)?, inner, &self.short, samples))
                    }
                    View::Remarks => Ok(docs::remark_doc(&row.raw, inner, &self.short)),
                    View::Structs => {
                        let name = row.cells.first().cloned().unwrap_or_default();
                        Ok(docs::struct_doc(&docs::load_struct(db, scope, &name)?, inner, &self.short))
                    }
                })();
                match built {
                    Ok(l) => lines = l,
                    Err(e) => {
                        lines = vec![Line::styled(format!(" cannot read this right now: {e:#}"), S::Warning)];
                        failed = Some(format!("{e:#}"));
                    }
                }
            }
            let top = if same_subject { self.preview.top } else { 0 };
            self.preview.set_lines(lines);
            self.preview.top = top;
            self.preview.cursor = top;
            self.preview.hscroll = 0;
            // A failed read is not remembered, so the next frame tries again.
            self.preview_key = if failed.is_some() { String::new() } else { key };
        }
        if let Some(row) = &row {
            title = match self.view {
                View::Functions => format!("Facts {}", row.cells.first().cloned().unwrap_or_default()),
                View::Findings => format!("Finding {}", row.key),
                View::Runs => format!("Run {}", row.key),
                View::Remarks => "Remark".to_string(),
                View::Structs => format!("Struct {}", row.cells.first().cloned().unwrap_or_default()),
            };
        }
        let total = self.preview.lines.len();
        let shown_to = (self.preview.top + area.height.saturating_sub(1) as usize).min(total);
        let position = if waiting {
            "…".to_string()
        } else if total > area.height.saturating_sub(1) as usize {
            format!("{shown_to}/{total}  Shift-↑↓ scroll")
        } else {
            String::new()
        };
        title_bar(c, Rect::new(area.x, area.y, area.width, 1), &title, &position, false);
        let content = Rect::new(area.x, area.y + 1, area.width, area.height.saturating_sub(1));
        if waiting {
            // The previous row's detail would be misleading under the new title.
        } else if self.preview.lines.is_empty() {
            draw::message(c, content, &[("nothing selected".to_string(), S::Dim)]);
        } else {
            draw_pane(c, content, &mut self.preview, &PaneLook { focused: false, cursor: false, link: None });
        }
    }

    fn draw_screen(&mut self, c: &mut Canvas, area: Rect) {
        let App { store, scope, binary, short, images, stack, .. } = self;
        let (Some(db), Some(scope)) = (store.db(), scope.as_ref()) else { return };
        let Some(screen) = stack.last_mut() else { return };
        let mut env = Env { db, scope, binary: binary.as_ref(), short, images };
        let prepared = match screen {
            Screen::Doc(s) => s.prepare(&mut env, area.width as usize),
            Screen::Function(s) => s.prepare(&mut env, Rect::new(area.x, area.y, area.width, area.height.saturating_sub(1))),
            Screen::File(s) => s.prepare(&mut env),
        };
        match screen {
            Screen::Doc(s) => s.draw(c, area),
            Screen::Function(s) => s.draw(c, area, short),
            Screen::File(s) => s.draw(c, area),
        }
        if let Err(e) = prepared {
            // The read failed (report busy): what is on screen is the previous state.
            store.mark_busy(format!("{e:#}"));
        }
    }

    fn draw_footer(&mut self, c: &mut Canvas, area: Rect) {
        let width = area.width as usize;
        if let Some(input) = &self.input {
            let what = match (input.find_from, self.view) {
                (Some(_), _) => "find in this pane",
                (None, View::Functions | View::Structs) => "name contains",
                (None, _) => "any column contains",
            };
            let used = c.put_s(area.x, area.y, area.width, &format!(" /{}", input.text), S::Bold);
            let x = area.x + used;
            c.put(x, area.y, 1, "▌", c.theme.style(S::AccentBold));
            c.put_s(x + 2, area.y, area.right().saturating_sub(x + 2), &format!(" {what} · Enter keep · Esc cancel"), S::Dim);
            return;
        }
        if let Some((message, style)) = &self.flash {
            c.put_s(area.x, area.y, area.width, &text::ellipsis(&format!(" {}", text::flat(message)), width), *style);
            return;
        }
        if let Health::Busy(why) = &self.store.health {
            let line = format!(" report busy, showing the last good read; retrying: {}", text::flat(why));
            c.put_s(area.x, area.y, area.width, &text::ellipsis(&line, width), S::Warning);
            return;
        }
        let mut x = area.x + 1;
        let (enter, keys): (Option<String>, &str) = match self.stack.last() {
            Some(screen) => (screen.hint(), screen.keys()),
            None if self.scope.is_none() => (None, "r re-read  ? help  q quit"),
            None => {
                let open = match self.view {
                    View::Remarks => "go to source",
                    _ => "open",
                };
                let keys = match self.view {
                    View::Functions => "/ filter  s sort  a all code  Tab view  v variant  ? help  q quit",
                    View::Findings => "/ filter  f facet  Tab view  v variant  ? help  q quit",
                    View::Runs => "/ filter  a all variants  Tab view  v variant  ? help  q quit",
                    View::Remarks => "/ filter  f kind  Tab view  v variant  ? help  q quit",
                    View::Structs => "/ filter  Tab view  v variant  ? help  q quit",
                };
                ((!self.rows().rows.is_empty()).then(|| open.to_string()), keys)
            }
        };
        if let Some(hint) = enter {
            x += c.put_s(x, area.y, area.right().saturating_sub(x), "Enter ", S::AccentBold);
            let room = (area.right().saturating_sub(x) as usize).min(40);
            x += c.put_s(x, area.y, room as u16, &text::ellipsis(&hint, room), S::Accent) + 2;
        }
        let room = area.right().saturating_sub(x) as usize;
        c.put_s(x, area.y, room as u16, &text::ellipsis(keys, room), S::Dim);
    }

    fn draw_help(&mut self, c: &mut Canvas, area: Rect) {
        let width = (area.width.saturating_sub(4)).min(96);
        let height = (area.height.saturating_sub(2)).min(HELP.len() as u16 + 2);
        if width < 20 || height < 3 {
            return;
        }
        let rect = Rect::new(area.x + (area.width - width) / 2, area.y + (area.height - height) / 2, width, height);
        c.clear(rect);
        let border = c.theme.style(S::Accent);
        c.rule(rect.x, rect.y, rect.width, "─", border);
        c.rule(rect.x, rect.bottom() - 1, rect.width, "─", border);
        for y in rect.y..rect.bottom() {
            c.put(rect.x, y, 1, "│", border);
            c.put(rect.right() - 1, y, 1, "│", border);
        }
        for (x, y, ch) in [
            (rect.x, rect.y, "┌"),
            (rect.right() - 1, rect.y, "┐"),
            (rect.x, rect.bottom() - 1, "└"),
            (rect.right() - 1, rect.bottom() - 1, "┘"),
        ] {
            c.put(x, y, 1, ch, border);
        }
        let inner = height as usize - 2;
        let max_scroll = HELP.len().saturating_sub(inner);
        let scroll = self.help.unwrap_or(0).min(max_scroll);
        self.help = Some(scroll);
        c.put_s(rect.x + 2, rect.y, rect.width - 4, " abyss keys ", S::AccentBold);
        let foot = if max_scroll > 0 { format!(" j/k scroll ({}/{}) · any other key closes ", scroll + inner, HELP.len()) } else { " any key closes ".to_string() };
        c.put_s(rect.x + 2, rect.bottom() - 1, rect.width - 4, &foot, S::Dim);
        for (i, (line, style)) in HELP.iter().skip(scroll).take(inner).enumerate() {
            let room = rect.width as usize - 3;
            c.put_s(rect.x + 2, rect.y + 1 + i as u16, room as u16, &text::ellipsis(line, room), *style);
        }
    }
}
