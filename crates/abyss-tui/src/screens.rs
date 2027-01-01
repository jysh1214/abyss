//! Detail screens pushed on top of a list: a finding, a run, a struct (all documents in a
//! single pane), a function, a source file.

use crate::docs::{self, FindingData, RunData, StructData};
use crate::draw::{self, draw_pane, title_bar, Canvas, PaneLook};
use crate::function::{navigate, Env, FileScreen, FunctionScreen, Outcome};
use crate::keys::Key;
use crate::lists::Short;
use crate::pane::{Line, Pane};
use crate::theme::S;
use anyhow::Result;
use ratatui::layout::Rect;

pub enum DocKind {
    Finding { id: i64, data: Option<FindingData>, seen: Option<(String, i64)> },
    Run { id: i64, data: Option<RunData>, inlined: bool, samples: Option<i64> },
    Struct { name: String, data: Option<StructData> },
}

/// A document in one scrolling pane. The data is re-read when the report changes and laid
/// out again when the width changes; the cursor keeps its row.
pub struct DocScreen {
    pub kind: DocKind,
    pub pane: Pane,
    width: usize,
    /// Data must be read (again) before the next draw.
    stale: bool,
    /// Lines must be rebuilt from the data.
    dirty: bool,
}

impl DocScreen {
    pub fn new(kind: DocKind) -> DocScreen {
        DocScreen { kind, pane: Pane::default(), width: 0, stale: true, dirty: true }
    }

    pub fn invalidate(&mut self) {
        self.stale = true;
    }

    pub fn title(&self) -> String {
        match &self.kind {
            DocKind::Finding { id, .. } => format!("Finding {id}"),
            DocKind::Run { id, .. } => format!("Run {id}"),
            DocKind::Struct { name, .. } => format!("Struct {name}"),
        }
    }

    pub fn prepare(&mut self, env: &mut Env, width: usize) -> Result<()> {
        if self.stale {
            match &mut self.kind {
                DocKind::Finding { id, data, .. } => *data = Some(docs::load_finding(env.db, *id)?),
                DocKind::Run { id, data, inlined, .. } => *data = Some(docs::load_run(env.db, env.scope, *id, *inlined)?),
                DocKind::Struct { name, data } => *data = Some(docs::load_struct(env.db, env.scope, name)?),
            }
            self.stale = false;
            self.dirty = true;
        }
        if self.dirty || self.width != width {
            let lines = self.build(width, env.short);
            self.pane.set_lines(lines);
            self.width = width;
            self.dirty = false;
        }
        Ok(())
    }

    fn build(&self, width: usize, short: &Short) -> Vec<Line> {
        let inner = width.saturating_sub(1);
        match &self.kind {
            DocKind::Finding { data: Some(d), seen, .. } => docs::finding_doc(d, inner, short, seen.clone()),
            DocKind::Run { data: Some(d), samples, .. } => docs::run_doc(d, inner, short, *samples),
            DocKind::Struct { data: Some(d), .. } => docs::struct_doc(d, inner, short),
            _ => vec![Line::styled(" not loaded yet (the report is busy)", S::Dim)],
        }
    }

    pub fn handle_key(&mut self, key: Key) -> Outcome {
        match key {
            Key::Esc | Key::Backspace => Outcome::Back,
            Key::Enter => match self.pane.current().and_then(|l| l.action.clone()) {
                Some(action) => Outcome::Do(action),
                None => Outcome::Handled,
            },
            Key::Char('i') => match &mut self.kind {
                DocKind::Run { inlined, .. } => {
                    *inlined = !*inlined;
                    self.stale = true;
                    Outcome::Handled
                }
                _ => Outcome::Ignored,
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
        title_bar(c, Rect::new(area.x, area.y, area.width, 1), &self.title(), &position, true);
        let content = Rect::new(area.x, area.y + 1, area.width, area.height - 1);
        draw_pane(c, content, &mut self.pane, &PaneLook { focused: true, cursor: true, link: None });
    }
}

pub enum Screen {
    Doc(Box<DocScreen>),
    Function(Box<FunctionScreen>),
    File(FileScreen),
}

impl Screen {
    pub fn handle_key(&mut self, key: Key) -> Outcome {
        match self {
            Screen::Doc(s) => s.handle_key(key),
            Screen::Function(s) => s.handle_key(key),
            Screen::File(s) => s.handle_key(key),
        }
    }

    /// The pane that has the focus (what `/` searches).
    pub fn pane_mut(&mut self) -> &mut crate::pane::Pane {
        match self {
            Screen::Doc(s) => &mut s.pane,
            Screen::Function(s) => &mut s.panes[s.focus],
            Screen::File(s) => &mut s.pane,
        }
    }

    pub fn hint(&self) -> Option<String> {
        match self {
            Screen::Doc(s) => s.hint(),
            Screen::Function(s) => s.hint(),
            Screen::File(s) => s.hint(),
        }
    }

    /// One-line key help for the footer.
    pub fn keys(&self) -> &'static str {
        match self {
            Screen::Doc(d) if matches!(d.kind, DocKind::Run { .. }) => {
                "Esc back  ? help  / find  ] next link  i inlined profile  v variant  q quit"
            }
            Screen::Doc(_) => "Esc back  ? help  / find  ] next link  ←/→ scroll  v variant  q quit",
            Screen::Function(_) => "Esc back  ? help  Tab/f/s/d/p pane  </> move pane  / find  ←/→ scroll  q quit",
            Screen::File(_) => "Esc back  ? help  / find  ←/→ scroll  q quit",
        }
    }
}
