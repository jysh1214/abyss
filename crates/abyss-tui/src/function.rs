//! Function detail: four panes (facts, source, disassembly, pseudo-C), two of them side by
//! side (one on a narrow terminal). The cursor of the focused code pane selects machine-code
//! addresses; the other code panes mark the lines that stand for the same addresses and
//! scroll to them, so source, disassembly and pseudo-C stay in step.

use crate::code::{self, CodeCtx, ImageCache, Note};
use crate::docs;
use crate::draw::{self, draw_pane, title_bar, Canvas, PaneLook};
use crate::keys::Key;
use crate::lists::Short;
use crate::pane::{normalize_ranges, Action, Pane};
use crate::text;
use crate::theme::S;
use abyss_db::views::{self, BinaryRef, FunctionRef, Scope};
use abyss_db::{Db, Table};
use anyhow::Result;
use ratatui::layout::Rect;
use std::collections::HashMap;

pub const FACTS: usize = 0;
pub const SOURCE: usize = 1;
pub const DISASM: usize = 2;
pub const PSEUDO: usize = 3;
pub const NAMES: [&str; 4] = ["Facts", "Source", "Disassembly", "Pseudo-C"];
const KEYS: [char; 4] = ['f', 's', 'd', 'p'];
/// Left-to-right order of the panes unless the user has arranged them differently.
pub const DEFAULT_ORDER: [usize; 4] = [FACTS, SOURCE, DISASM, PSEUDO];

/// What a screen needs from the application to load its data.
pub struct Env<'a> {
    pub db: &'a Db,
    pub scope: &'a Scope,
    pub binary: Option<&'a BinaryRef>,
    pub short: &'a Short,
    pub images: &'a mut ImageCache,
}

/// What a key press asks the application to do.
pub enum Outcome {
    Handled,
    Ignored,
    Back,
    Do(Action),
}

/// Cursor movement and scrolling shared by every pane. Moving and scrolling is done with
/// the arrow keys and their companions (PgUp, PgDn, Home, End) only; letters are left
/// for commands.
pub fn navigate(pane: &mut Pane, key: Key) -> bool {
    let page = pane.page() as isize;
    match key {
        Key::Down => pane.move_by(1),
        Key::Up => pane.move_by(-1),
        Key::PgDn => pane.move_by(page),
        Key::PgUp => pane.move_by(-page),
        Key::Home => {
            pane.move_to(0);
            pane.hscroll = 0;
        }
        Key::End => pane.move_to(usize::MAX),
        Key::Right => pane.scroll_sideways(8),
        Key::Left => pane.scroll_sideways(-8),
        // Next / previous line that Enter can follow (a frame, a finding, a call).
        Key::Char(']') => {
            if let Some(i) = pane.lines.iter().enumerate().skip(pane.cursor + 1).find(|(_, l)| l.action.is_some()) {
                pane.move_to(i.0);
            }
        }
        Key::Char('[') => {
            if let Some(i) = pane.lines.iter().enumerate().take(pane.cursor).rev().find(|(_, l)| l.action.is_some()) {
                pane.move_to(i.0);
            }
        }
        _ => return false,
    }
    true
}

pub struct FunctionScreen {
    pub f: FunctionRef,
    pub focus: usize,
    /// Left-to-right arrangement: position -> pane id. The user moves panes with `<` `>`.
    pub order: [usize; 4],
    /// Position (in `order`) of the leftmost visible pane.
    first: usize,
    /// Panes visible at the last draw.
    count: usize,
    pub panes: [Pane; 4],
    loaded: [bool; 4],
    facts: Vec<(String, Table)>,
    facts_ok: bool,
    facts_width: usize,
    notes: HashMap<i64, Vec<Note>>,
    source_title: String,
    warnings: usize,
    prof_run: Option<i64>,
    /// The profile run whose samples to show instead of the variant's latest one.
    pinned_run: Option<i64>,
    /// Source line to put the cursor on once the source pane is loaded.
    want_line: Option<i64>,
    link: Vec<(u64, u64)>,
    /// (focused pane, cursor row, load count) the link was last computed for.
    synced: Option<(usize, usize, u32)>,
    loads: u32,
}

impl FunctionScreen {
    pub fn new(f: FunctionRef, at_line: Option<i64>, order: [usize; 4]) -> FunctionScreen {
        let focus = if f.file.is_some() { SOURCE } else { DISASM };
        FunctionScreen {
            f,
            focus,
            order,
            first: order.iter().position(|id| *id == focus).unwrap_or(0),
            count: 1,
            panes: Default::default(),
            loaded: [false; 4],
            facts: Vec::new(),
            facts_ok: false,
            facts_width: 0,
            notes: HashMap::new(),
            source_title: String::new(),
            warnings: 0,
            prof_run: None,
            pinned_run: None,
            want_line: at_line,
            link: Vec::new(),
            synced: None,
            loads: 0,
        }
    }

    /// Re-point the screen at the same function after the report changed (ids move when a
    /// binary is re-indexed); everything is re-read on the next draw.
    pub fn retarget(&mut self, f: FunctionRef) {
        self.f = f;
        self.loaded = [false; 4];
        self.facts_ok = false;
    }

    /// Show the samples of this profile run (the screen was opened from one of its rows).
    pub fn pin_profile(&mut self, run: Option<i64>) {
        self.pinned_run = run;
    }

    pub fn go_to_line(&mut self, line: i64) {
        self.want_line = Some(line);
        self.focus = SOURCE;
        self.place_cursor();
    }

    fn place_cursor(&mut self) {
        if !self.loaded[SOURCE] {
            return;
        }
        if let Some(line) = self.want_line.take() {
            if let Some(row) = self.panes[SOURCE].row_of_source_line(line) {
                self.panes[SOURCE].move_to(row);
                self.panes[SOURCE].reveal(row);
            }
        }
    }

    /// How many panes are shown side by side: one on a narrow terminal, otherwise two.
    /// Never more, however wide the terminal is: three columns of code are too dense to
    /// read, and the extra width is better spent on longer lines.
    fn capacity(width: u16) -> usize {
        match width {
            0..=99 => 1,
            _ => 2,
        }
    }

    /// Where a pane sits in the left-to-right arrangement.
    fn position(&self, id: usize) -> usize {
        self.order.iter().position(|p| *p == id).unwrap_or(0)
    }

    /// The visible panes, left to right: neighbours in the arrangement, slid so that the
    /// focused one is among them.
    fn window(&mut self, width: u16) -> Vec<usize> {
        let count = Self::capacity(width);
        let at = self.position(self.focus);
        if at < self.first {
            self.first = at;
        }
        if at >= self.first + count {
            self.first = at + 1 - count;
        }
        self.first = self.first.min(4 - count);
        self.count = count;
        self.order[self.first..self.first + count].to_vec()
    }

    /// Move the focused pane one place left or right in the arrangement.
    fn move_focused(&mut self, right: bool) -> bool {
        let at = self.position(self.focus);
        let to = if right { at + 1 } else { at.wrapping_sub(1) };
        if to >= 4 {
            return false;
        }
        self.order.swap(at, to);
        true
    }

    fn source_range(&self) -> Option<(i64, i64)> {
        let (_, t) = self.facts.iter().find(|(title, _)| title == "source")?;
        let row = t.rows.first()?;
        let loc = t.col("loc").and_then(|i| row.get(i))?.show();
        let (path, line) = text::split_loc(&loc)?;
        let lines = t.col("lines").and_then(|i| row.get(i))?.as_i64()?;
        (Some(path) == self.f.file.as_deref() && lines > 0).then_some((line, line.saturating_add(lines - 1)))
    }

    /// Load whatever the visible panes still need. Database errors are returned (the report
    /// may be busy); problems with the binary become the content of the pane they affect.
    pub fn prepare(&mut self, env: &mut Env, area: Rect) -> Result<()> {
        let window = self.window(area.width);
        let pane_width = (area.width as usize).saturating_sub(window.len() - 1) / window.len();
        if !self.facts_ok {
            self.facts = views::function_facts(env.db, env.scope, &self.f, 200)?.sections;
            self.prof_run = match self.pinned_run {
                Some(run) => Some(run),
                None => views::latest_profile_run(env.db, env.scope.variant_id)?,
            };
            self.facts_ok = true;
            self.loaded[FACTS] = false;
        }
        let ctx = CodeCtx { db: env.db, scope: env.scope, short: env.short };
        let what = ["facts", "source", "disassembly", "pseudo-C"];
        for id in window {
            if id == FACTS && (self.facts_width != pane_width || !self.loaded[FACTS]) {
                self.panes[FACTS].set_lines(docs::facts_doc(&self.facts, pane_width.saturating_sub(1), env.short, &self.f));
                self.facts_width = pane_width;
                self.loaded[FACTS] = true;
                continue;
            }
            if self.loaded[id] {
                continue;
            }
            match id {
                SOURCE => {
                    let data = code::build_source(&ctx, Some(&self.f), None, self.source_range(), self.prof_run)?;
                    let first_load = self.panes[SOURCE].lines.is_empty();
                    self.panes[SOURCE].set_lines(data.lines);
                    self.notes = data.notes;
                    self.source_title = data.title;
                    if first_load {
                        // Start on the first line of code, not on the info line above it.
                        let row = self.panes[SOURCE].lines.iter().position(|l| l.source_line.is_some()).unwrap_or(0);
                        self.panes[SOURCE].move_to(row);
                    }
                }
                DISASM | PSEUDO => {
                    let lines = match env.binary {
                        None => code::unavailable(what[id], "no binary is indexed for this variant", pane_width),
                        Some(binary) => match env.images.get(binary, env.short) {
                            Err(why) => code::unavailable(what[id], &why, pane_width),
                            Ok(loaded) if id == DISASM => {
                                code::build_disasm(&ctx, &self.f, &loaded.image, self.prof_run, pane_width)?
                            }
                            Ok(loaded) => {
                                let (lines, warnings) = code::build_pseudo(&self.f, loaded, pane_width);
                                self.warnings = warnings;
                                lines
                            }
                        },
                    };
                    self.panes[id].set_lines(lines);
                }
                _ => {}
            }
            self.loaded[id] = true;
            self.loads += 1;
        }
        self.place_cursor();
        self.sync_link();
        Ok(())
    }

    /// Recompute which addresses the focused pane's cursor selects, and bring the other
    /// code panes to the lines that stand for them.
    fn sync_link(&mut self) {
        if self.focus == FACTS {
            return;
        }
        let key = (self.focus, self.panes[self.focus].cursor, self.loads);
        if self.synced == Some(key) {
            return;
        }
        self.synced = Some(key);
        let pane = &self.panes[self.focus];
        // In the disassembly, a row without code of its own (`; file:line`, `; inlined:`)
        // selects the instruction that follows it. Elsewhere a line without code selects
        // nothing: a comment or a declaration has no machine code to point at.
        let reach = if self.focus == DISASM { 3 } else { 1 };
        let ranges =
            pane.lines.iter().skip(pane.cursor).take(reach).find(|l| !l.ranges.is_empty()).map(|l| l.ranges.clone());
        self.link = normalize_ranges(ranges.unwrap_or_default());
        for id in [SOURCE, DISASM, PSEUDO] {
            if id == self.focus || !self.loaded[id] {
                continue;
            }
            if let Some(row) = self.panes[id].first_linked(&self.link) {
                self.panes[id].move_to(row);
                self.panes[id].reveal(row);
            }
        }
    }

    pub fn handle_key(&mut self, key: Key) -> Outcome {
        match key {
            Key::Tab => self.focus = self.order[(self.position(self.focus) + 1) % 4],
            Key::BackTab => self.focus = self.order[(self.position(self.focus) + 3) % 4],
            // Rearranging: the application notices the new order, remembers it and says so.
            Key::Char('>') => {
                self.move_focused(true);
            }
            Key::Char('<') => {
                self.move_focused(false);
            }
            Key::Char('=') => self.order = DEFAULT_ORDER,
            Key::Char(c) if KEYS.contains(&c) => self.focus = KEYS.iter().position(|k| *k == c).unwrap_or(0),
            Key::Esc | Key::Backspace => return Outcome::Back,
            Key::Enter => {
                let Some(action) = self.panes[self.focus].current().and_then(|l| l.action.clone()) else {
                    return Outcome::Handled;
                };
                match action {
                    Action::Address(addr) => {
                        let pane = &mut self.panes[DISASM];
                        if let Some(row) = pane.lines.iter().position(|l| l.ranges.iter().any(|r| r.0 <= addr && addr < r.1)) {
                            pane.move_to(row);
                            pane.reveal(row);
                        }
                    }
                    Action::Location { function: Some(name), file, line: Some(line) }
                        if name == self.f.name && file.as_deref() == self.f.file.as_deref() =>
                    {
                        // A location inside this function: move, do not open a second copy.
                        self.go_to_line(line);
                    }
                    other => return Outcome::Do(other),
                }
            }
            other => {
                if !navigate(&mut self.panes[self.focus], other) {
                    return Outcome::Ignored;
                }
            }
        }
        Outcome::Handled
    }

    /// What Enter would do on the focused line, for the footer.
    pub fn hint(&self) -> Option<String> {
        self.panes[self.focus].current().and_then(|l| l.action.as_ref()).map(|a| a.hint())
    }

    pub fn draw(&mut self, c: &mut Canvas, area: Rect, short: &Short) {
        if area.height < 2 || area.width < 4 {
            return;
        }
        self.sync_link();
        let window = self.window(area.width);

        // Identity of the function on the left, the pane selector on the right.
        let mut selector: Vec<(String, S)> = Vec::new();
        for i in self.order {
            let label = format!("{} {}", KEYS[i], NAMES[i]);
            let visible = window.contains(&i);
            let style = if i == self.focus { S::AccentBold } else if visible { S::Bold } else { S::Dim };
            selector.push((if visible { format!("[{label}]") } else { format!(" {label} ") }, style));
        }
        let selector_width: usize = selector.iter().map(|(s, _)| text::width(s) + 1).sum();
        let mut identity = format!(" {}  {:#x}  {} bytes", self.f.display, self.f.addr, self.f.size);
        if let (Some(file), Some(line)) = (&self.f.file, self.f.line) {
            identity.push_str(&format!("  {}:{line}", short.path(file)));
        }
        let w = area.width as usize;
        let show_selector = w >= selector_width + 12;
        let room = if show_selector { w - selector_width - 1 } else { w };
        c.put_s(area.x, area.y, room as u16, &text::ellipsis(&identity, room), S::Bold);
        if show_selector {
            let mut x = area.x + (w - selector_width) as u16;
            for (label, style) in &selector {
                x += c.put_s(x, area.y, area.right().saturating_sub(x), label, *style) + 1;
            }
        }

        let body = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
        let n = window.len() as u16;
        let pane_width = (body.width.saturating_sub(n - 1)) / n;
        let mut x = body.x;
        for (slot, id) in window.iter().copied().enumerate() {
            let last = slot as u16 + 1 == n;
            let width = if last { body.right().saturating_sub(x) } else { pane_width };
            let rect = Rect::new(x, body.y, width, body.height);
            self.draw_pane(c, rect, id);
            x += width;
            if !last {
                for y in body.y..body.bottom() {
                    c.put_s(x, y, 1, "│", S::Dim);
                }
                x += 1;
            }
        }
    }

    fn draw_pane(&mut self, c: &mut Canvas, rect: Rect, id: usize) {
        if rect.height == 0 || rect.width == 0 {
            return;
        }
        let focused = id == self.focus;
        let title = match id {
            SOURCE if !self.source_title.is_empty() => format!("Source {}", self.source_title),
            PSEUDO if self.warnings > 0 => format!("Pseudo-C · {} warning{}", self.warnings, if self.warnings == 1 { "" } else { "s" }),
            _ => NAMES[id].to_string(),
        };
        let pane = &mut self.panes[id];
        let position = draw::position(pane.cursor, pane.lines.len());
        title_bar(c, Rect::new(rect.x, rect.y, rect.width, 1), &title, &position, focused);
        let mut content = Rect::new(rect.x, rect.y + 1, rect.width, rect.height - 1);

        // Findings and missed optimizations of the source line under the cursor.
        let mut strip: Vec<Note> = Vec::new();
        if id == SOURCE {
            if let Some(notes) = pane.current().and_then(|l| l.source_line).and_then(|n| self.notes.get(&n)) {
                strip = notes.clone();
            }
        }
        let strip_rows = strip.len().min(3).min(content.height.saturating_sub(3) as usize) as u16;
        content.height -= strip_rows;
        let link = (!focused && id != FACTS && !self.link.is_empty()).then_some(self.link.as_slice());
        draw_pane(c, content, pane, &PaneLook { focused, cursor: true, link });
        for (i, note) in strip.iter().take(strip_rows as usize).enumerate() {
            let y = content.bottom() + i as u16;
            let more = strip.len() - strip_rows as usize;
            let mut line = format!(" {} {}", note.mark, note.text);
            if i + 1 == strip_rows as usize && more > 0 {
                line = format!(" {} (+{more} more on this line) {}", note.mark, note.text);
            }
            c.put_s(rect.x, y, rect.width, &text::ellipsis(&line, rect.width as usize), note.style);
        }
    }
}

/// A source file on its own, for locations that are not inside a function of the binary.
pub struct FileScreen {
    pub file: String,
    pub pane: Pane,
    notes: HashMap<i64, Vec<Note>>,
    title: String,
    loaded: bool,
    want_line: Option<i64>,
}

impl FileScreen {
    pub fn new(file: String, line: Option<i64>) -> FileScreen {
        FileScreen { file, pane: Pane::default(), notes: HashMap::new(), title: String::new(), loaded: false, want_line: line }
    }

    pub fn invalidate(&mut self) {
        self.loaded = false;
    }

    pub fn prepare(&mut self, env: &mut Env) -> Result<()> {
        if self.loaded {
            return Ok(());
        }
        let ctx = CodeCtx { db: env.db, scope: env.scope, short: env.short };
        let data = code::build_source(&ctx, None, Some(&self.file), None, None)?;
        self.pane.set_lines(data.lines);
        self.notes = data.notes;
        self.title = data.title;
        self.loaded = true;
        if let Some(line) = self.want_line.take() {
            if let Some(row) = self.pane.row_of_source_line(line) {
                self.pane.move_to(row);
                self.pane.reveal(row);
            }
        }
        Ok(())
    }

    pub fn handle_key(&mut self, key: Key) -> Outcome {
        match key {
            Key::Esc | Key::Backspace => Outcome::Back,
            Key::Enter => match self.pane.current().and_then(|l| l.action.clone()) {
                Some(action) => Outcome::Do(action),
                None => Outcome::Handled,
            },
            other if navigate(&mut self.pane, other) => Outcome::Handled,
            _ => Outcome::Ignored,
        }
    }

    pub fn hint(&self) -> Option<String> {
        self.pane.current().and_then(|l| l.action.as_ref()).map(|a| a.hint())
    }

    pub fn draw(&mut self, c: &mut Canvas, area: Rect) {
        if area.height < 2 {
            return;
        }
        let position = draw::position(self.pane.cursor, self.pane.lines.len());
        title_bar(c, Rect::new(area.x, area.y, area.width, 1), &format!("Source {}", self.title), &position, true);
        let mut content = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
        let strip: Vec<Note> =
            self.pane.current().and_then(|l| l.source_line).and_then(|n| self.notes.get(&n)).cloned().unwrap_or_default();
        let strip_rows = strip.len().min(3).min(content.height.saturating_sub(3) as usize) as u16;
        content.height -= strip_rows;
        draw_pane(c, content, &mut self.pane, &PaneLook { focused: true, cursor: true, link: None });
        for (i, note) in strip.iter().take(strip_rows as usize).enumerate() {
            let line = format!(" {} {}", note.mark, note.text);
            c.put_s(area.x, content.bottom() + i as u16, area.width, &text::ellipsis(&line, area.width as usize), note.style);
        }
    }
}
