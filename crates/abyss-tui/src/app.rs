//! The application as a state machine: `handle_key` changes state, `refresh` re-reads the
//! report, `draw` (in `ui.rs`) renders. `run` and `dump` drive the same three calls.

use crate::code::ImageCache;
use crate::draw::{ListState, Rows};
use crate::function::{FileScreen, FunctionScreen, Outcome};
use crate::keys::Key;
use crate::lists::{self, Short};
use crate::pane::{Action, Pane};
use crate::screens::{DocKind, DocScreen, Screen};
use crate::store::{Health, Store};
use crate::text;
use crate::theme::{Theme, S};
use crate::TuiOptions;
use abyss_db::project::Project;
use abyss_db::views::{self, BinaryRef, FnSort, FunctionRef, Scope};
use abyss_db::Table;
use anyhow::Result;
use std::collections::HashSet;

/// Lists load at most this many rows; the title says how many were left out.
const LIST_CAP: usize = 5000;
/// Detail screens kept for Esc; following calls forever must not grow without bound.
const STACK_CAP: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Functions,
    Findings,
    Runs,
    Remarks,
    Structs,
}

impl View {
    pub const ALL: [View; 5] = [View::Functions, View::Findings, View::Runs, View::Remarks, View::Structs];

    pub fn index(self) -> usize {
        View::ALL.iter().position(|v| *v == self).unwrap_or(0)
    }

    pub fn title(self) -> &'static str {
        match self {
            View::Functions => "Functions",
            View::Findings => "Findings",
            View::Runs => "Runs",
            View::Remarks => "Remarks",
            View::Structs => "Structs",
        }
    }
}

/// Sort keys of the function list: name shown, display column that carries the `▾`.
pub const SORTS: [(&str, usize); 7] =
    [("hot", 7), ("size", 1), ("name", 0), ("complexity", 4), ("frame", 2), ("findings", 5), ("address", 8)];

fn fn_sort(i: usize) -> FnSort {
    match i {
        0 => FnSort::Hot,
        1 => FnSort::Size,
        2 => FnSort::Name,
        3 => FnSort::Complexity,
        4 => FnSort::Frame,
        5 => FnSort::Findings,
        _ => FnSort::Addr,
    }
}

pub const REMARK_KINDS: [Option<&str>; 4] = [None, Some("missed"), Some("passed"), Some("analysis")];

#[derive(Default)]
pub(crate) struct FnList {
    pub rows: Rows,
    pub state: ListState,
    pub sort: usize,
    pub filter: String,
    /// Include library code (functions outside the files the build compiled).
    pub all_code: bool,
    pub loaded: bool,
    /// The next successful load puts the selection back at the top.
    restart: bool,
}

#[derive(Default)]
pub(crate) struct FindingList {
    /// Every finding of the revision, before the facet and text filters.
    pub all: Table,
    pub shown: Table,
    pub rows: Rows,
    pub state: ListState,
    pub facet: Option<String>,
    pub facets: Vec<String>,
    pub filter: String,
    /// Findings the user has had a chance to see; others are marked new.
    pub known: HashSet<i64>,
    pub fresh: usize,
    primed: bool,
}

#[derive(Default)]
pub(crate) struct RunList {
    /// Runs of every variant of the revision.
    pub all: Table,
    pub shown: Table,
    pub rows: Rows,
    pub state: ListState,
    pub only_variant: bool,
    pub filter: String,
    pub seen_max: i64,
    pub fresh: usize,
    primed: bool,
}

#[derive(Default)]
pub(crate) struct RemarkList {
    pub table: Table,
    pub rows: Rows,
    pub state: ListState,
    pub kind: usize,
    pub filter: String,
    pub loaded: bool,
}

#[derive(Default)]
pub(crate) struct StructList {
    pub rows: Rows,
    pub state: ListState,
    pub filter: String,
    pub loaded: bool,
}

pub(crate) struct Input {
    pub text: String,
    /// The filter before editing started, restored by Esc.
    before: String,
    /// Searching the focused pane of a detail screen (from this cursor row) rather than
    /// filtering a list.
    pub find_from: Option<usize>,
}

fn table_ids(t: &Table) -> impl Iterator<Item = i64> + '_ {
    let col = t.col("id").unwrap_or(0);
    t.rows.iter().filter_map(move |r| r.get(col).and_then(|c| c.as_i64()))
}

/// Errors from SQLite (busy, locked, mid-rebuild) are retried; other errors are answers
/// ("no such variant") and are shown as a state.
fn is_db_error(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<abyss_db::rusqlite::Error>())
}

pub struct App {
    pub(crate) project: Project,
    pub(crate) opts: TuiOptions,
    pub(crate) theme: Theme,
    pub(crate) short: Short,
    pub(crate) store: Store,
    pub(crate) scope: Option<Scope>,
    pub(crate) binary: Option<BinaryRef>,
    /// Why there is no scope / no binary, for the empty states.
    pub(crate) scope_msg: String,
    pub(crate) binary_msg: String,
    pub(crate) binary_has_dwarf: bool,
    pub(crate) variants: Vec<String>,
    pub(crate) binaries: Vec<String>,
    variant_choice: Option<String>,
    binary_choice: Option<String>,
    pub(crate) view: View,
    pub(crate) fns: FnList,
    pub(crate) findings: FindingList,
    pub(crate) runs: RunList,
    pub(crate) remarks: RemarkList,
    pub(crate) structs: StructList,
    pub(crate) stack: Vec<Screen>,
    pub(crate) preview: Pane,
    pub(crate) preview_key: String,
    pub(crate) input: Option<Input>,
    /// The last text searched for in a pane; `n` / `N` repeat it.
    find: String,
    /// Scroll offset of the help overlay when it is open.
    pub(crate) help: Option<usize>,
    /// One-line message in the footer until the next key.
    pub(crate) flash: Option<(String, S)>,
    pub(crate) images: ImageCache,
    /// Bumped on every successful reload; invalidates previews.
    pub(crate) generation: u64,
    /// More input is already waiting: draw quickly, leave the preview for the next frame.
    pub(crate) hurried: bool,
    /// Left-to-right order of the function-detail panes (position -> pane id).
    pub(crate) pane_order: [usize; 4],
    /// Write `pane_order` to the layout file when the user changes it.
    persist_layout: bool,
    quit: bool,
}

impl App {
    /// Build the application and read the report once. Never fails: a missing or busy
    /// report is a state the UI shows.
    pub fn new(project: &Project, opts: &TuiOptions) -> App {
        let mut app = App {
            project: project.clone(),
            opts: opts.clone(),
            theme: Theme::from_env(),
            short: Short::new(&project.root),
            store: Store::new(project),
            scope: None,
            binary: None,
            scope_msg: String::new(),
            binary_msg: String::new(),
            binary_has_dwarf: true,
            variants: Vec::new(),
            binaries: Vec::new(),
            variant_choice: None,
            binary_choice: None,
            view: View::Functions,
            fns: FnList::default(),
            findings: FindingList::default(),
            runs: RunList::default(),
            remarks: RemarkList::default(),
            structs: StructList::default(),
            stack: Vec::new(),
            preview: Pane::default(),
            preview_key: String::new(),
            input: None,
            find: String::new(),
            help: None,
            flash: None,
            images: ImageCache::default(),
            generation: 0,
            hurried: false,
            pane_order: crate::layout::load(opts.layout_file.as_deref()),
            persist_layout: false,
            quit: false,
        };
        app.refresh(true);
        app
    }

    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// Remember a changed pane arrangement in `TuiOptions::layout_file`. Off by default, so
    /// rendering a frame for a test or an agent never writes anything.
    pub fn set_persist_layout(&mut self, on: bool) {
        self.persist_layout = on;
    }

    /// Adopt the arrangement the user just made in the open function screen: apply it to
    /// the other open function screens, remember it, and say what it is now.
    fn sync_pane_order(&mut self) {
        let Some(Screen::Function(top)) = self.stack.last() else { return };
        if top.order == self.pane_order {
            return;
        }
        self.pane_order = top.order;
        for screen in &mut self.stack {
            if let Screen::Function(fs) = screen {
                fs.order = self.pane_order;
            }
        }
        let names: Vec<&str> = self.pane_order.iter().map(|id| crate::function::NAMES[*id]).collect();
        let mut note = format!("pane order: {}", names.join(" | "));
        if self.pane_order != crate::function::DEFAULT_ORDER {
            note.push_str("   (= restores the default)");
        }
        let mut style = S::Dim;
        if self.persist_layout {
            if let Some(path) = &self.opts.layout_file {
                if let Err(e) = crate::layout::save(path, self.pane_order) {
                    note = format!("pane order changed, but it could not be saved to {}: {e}", path.display());
                    style = S::Warning;
                }
            }
        }
        self.flash = Some((note, style));
    }

    /// Tell the next `draw` that more keys are queued behind it. The preview pane of a
    /// list is then not re-read for the row passing under the cursor.
    pub fn set_hurried(&mut self, hurried: bool) {
        self.hurried = hurried;
    }

    /// Re-read the report if it changed since the last call (or always, with `force`).
    /// Returns true if the screen may look different now.
    pub fn refresh(&mut self, force: bool) -> bool {
        let was = self.store.health.clone();
        let changed = self.store.poll();
        if !(changed || force) {
            return was != self.store.health;
        }
        let (fresh_findings, fresh_runs) = (self.findings.fresh, self.runs.fresh);
        match self.try_reload() {
            Ok(()) => {
                if self.store.db().is_some() {
                    self.store.mark_live();
                }
                self.generation += 1;
            }
            Err(e) => self.store.mark_busy(format!("{e:#}")),
        }
        let mut news = Vec::new();
        if self.findings.fresh > fresh_findings {
            let n = self.findings.fresh - fresh_findings;
            news.push(format!("{n} new finding{}", if n == 1 { "" } else { "s" }));
        }
        if self.runs.fresh > fresh_runs {
            let n = self.runs.fresh - fresh_runs;
            news.push(format!("{n} new run{}", if n == 1 { "" } else { "s" }));
        }
        if !news.is_empty() {
            self.flash = Some((format!("{} (marked +)", news.join(", ")), S::AccentBold));
        }
        true
    }

    fn try_reload(&mut self) -> Result<()> {
        let Some(db) = self.store.db() else {
            self.scope = None;
            self.binary = None;
            self.scope_msg = match &self.store.health {
                Health::Missing(why) | Health::Busy(why) => why.clone(),
                Health::Live => String::new(),
            };
            self.stack.clear();
            return Ok(());
        };

        // 1. Revision and variant. A variant picked with `v` may not exist in a newer
        // revision; then fall back to the one the UI was started with.
        let mut candidates = vec![self.opts.variant.clone()];
        if let Some(choice) = &self.variant_choice {
            candidates.insert(0, Some(choice.clone()));
        }
        let mut resolved = None;
        let mut problem = String::new();
        for variant in &candidates {
            match views::resolve_scope(db, self.opts.revision.as_deref(), variant.as_deref()) {
                Ok(scope) => {
                    resolved = Some(scope);
                    break;
                }
                Err(e) if is_db_error(&e) => return Err(e),
                Err(e) => {
                    if problem.is_empty() {
                        problem = format!("{e:#}");
                    }
                    if self.variant_choice.is_some() && *variant == self.variant_choice {
                        self.variant_choice = None;
                    }
                }
            }
        }
        let Some(scope) = resolved else {
            self.scope = None;
            self.binary = None;
            self.scope_msg = problem;
            self.stack.clear();
            return Ok(());
        };
        if !problem.is_empty() {
            self.flash = Some((problem, S::Warning));
        }
        let old_build = self.binary.as_ref().map(|b| b.build_id.clone());

        // 2. Variants of the revision and binaries of the variant, for cycling.
        let status = views::status(db).page(db, 1000, 0)?;
        let (rev_col, var_col) = (status.col("revision").unwrap_or(0), status.col("variant").unwrap_or(1));
        self.variants =
            status.rows.iter().filter(|r| r[rev_col].show() == scope.revision).map(|r| r[var_col].show()).collect();
        let bins = views::binaries(&scope).page(db, 1000, 0)?;
        let (path_col, dwarf_col) = (bins.col("path").unwrap_or(1), bins.col("dwarf").unwrap_or(5));
        self.binaries = bins.rows.iter().map(|r| r[path_col].show()).collect();

        let mut candidates = vec![self.opts.binary.clone()];
        if let Some(choice) = &self.binary_choice {
            candidates.insert(0, Some(choice.clone()));
        }
        let mut binary = None;
        self.binary_msg.clear();
        for selector in &candidates {
            match views::resolve_binary(db, &scope, selector.as_deref()) {
                Ok(b) => {
                    binary = Some(b);
                    self.binary_msg.clear();
                    break;
                }
                Err(e) if is_db_error(&e) => return Err(e),
                Err(e) => {
                    if self.binary_msg.is_empty() {
                        self.binary_msg = format!("{e:#}");
                    }
                    if self.binary_choice.is_some() && *selector == self.binary_choice {
                        self.binary_choice = None;
                    }
                }
            }
        }
        self.binary_has_dwarf = binary
            .as_ref()
            .and_then(|b| bins.rows.iter().find(|r| r[path_col].show() == b.path))
            .map(|r| r[dwarf_col].as_i64() != Some(0))
            .unwrap_or(true);
        self.scope = Some(scope);
        self.binary = binary;

        // 3. Lists. Findings and runs always (the tab badges count them); the others when shown.
        self.load_findings()?;
        self.load_runs()?;
        self.fns.loaded = false;
        self.remarks.loaded = false;
        self.structs.loaded = false;
        self.load_view(self.view)?;

        // 4. Detail screens: same things, re-read lazily on the next draw.
        let Some(db) = self.store.db() else { return Ok(()) };
        let same_build = old_build.is_some() && old_build == self.binary.as_ref().map(|b| b.build_id.clone());
        let mut dropped = Vec::new();
        let binary = self.binary.as_ref();
        self.stack.retain_mut(|screen| match screen {
            Screen::Doc(doc) => {
                doc.invalidate();
                true
            }
            Screen::File(file) => {
                file.invalidate();
                true
            }
            Screen::Function(fs) => {
                // Function ids change when a binary is indexed again: find it anew, by
                // address when the build is the same, by name otherwise.
                let found = binary.and_then(|b| {
                    let by_addr = same_build
                        .then(|| views::find_function(db, b.id, &format!("{:#x}", fs.f.addr)).ok())
                        .flatten()
                        .filter(|f| f.name == fs.f.name);
                    by_addr.or_else(|| views::find_function(db, b.id, &fs.f.name).ok())
                });
                match found {
                    Some(f) => {
                        fs.retarget(f);
                        true
                    }
                    None => {
                        dropped.push(fs.f.display.clone());
                        false
                    }
                }
            }
        });
        if let (Some(name), Some(scope)) = (dropped.first(), &self.scope) {
            self.flash = Some((format!("{name} is not in the binary of variant {}", scope.variant), S::Warning));
        }
        Ok(())
    }

    fn load_view(&mut self, view: View) -> Result<()> {
        match view {
            View::Functions => self.load_functions(),
            View::Findings | View::Runs => Ok(()),
            View::Remarks => self.load_remarks(),
            View::Structs => self.load_structs(),
        }
    }

    fn load_functions(&mut self) -> Result<()> {
        let (Some(db), Some(scope)) = (self.store.db(), &self.scope) else { return Ok(()) };
        let key = self.fns.rows.rows.get(self.fns.state.sel).map(|r| r.key.clone());
        let name = key.as_deref().and_then(|k| k.rsplit_once('@')).map(|(n, _)| n.to_string());
        self.fns.rows = match &self.binary {
            None => Rows::default(),
            Some(binary) => {
                let grep = (!self.fns.filter.is_empty()).then_some(self.fns.filter.as_str());
                let q = views::functions(db, scope, binary.id, grep, fn_sort(self.fns.sort), !self.fns.all_code)?;
                lists::function_rows(&q.page(db, LIST_CAP, 0)?, &self.short)
            }
        };
        // Same function at the same address; after a rebuild or a variant change, same name.
        let rows = &self.fns.rows.rows;
        if std::mem::take(&mut self.fns.restart) {
            self.fns.state = ListState::default();
            self.fns.loaded = true;
            return Ok(());
        }
        let key = key.filter(|k| rows.iter().any(|r| &r.key == k)).or_else(|| {
            let name = name?;
            rows.iter().find(|r| r.cells.first() == Some(&name)).map(|r| r.key.clone())
        });
        self.fns.state.reselect(rows, key.as_deref());
        self.fns.loaded = true;
        Ok(())
    }

    fn load_findings(&mut self) -> Result<()> {
        let (Some(db), Some(scope)) = (self.store.db(), &self.scope) else { return Ok(()) };
        let l = &mut self.findings;
        l.all = views::findings(scope, None, None, None, None).page(db, LIST_CAP, 0)?;
        let facet_col = l.all.col("facet").unwrap_or(1);
        let mut facets: Vec<String> = l.all.rows.iter().map(|r| r[facet_col].show()).collect();
        facets.sort();
        facets.dedup();
        l.facets = facets;
        l.shown = match &l.facet {
            Some(facet) => views::findings(scope, Some(facet), None, None, None).page(db, LIST_CAP, 0)?,
            None => l.all.clone(),
        };
        if !l.primed {
            l.known = table_ids(&l.all).collect();
            l.primed = true;
        }
        l.fresh = table_ids(&l.all).filter(|id| !l.known.contains(id)).count();
        self.rebuild_findings();
        Ok(())
    }

    fn rebuild_findings(&mut self) {
        let l = &mut self.findings;
        let key = l.rows.rows.get(l.state.sel).map(|r| r.key.clone());
        l.rows = lists::finding_rows(&l.shown, &self.short, &l.known, &l.filter);
        l.state.reselect(&l.rows.rows, key.as_deref());
    }

    fn load_runs(&mut self) -> Result<()> {
        let (Some(db), Some(scope)) = (self.store.db(), &self.scope) else { return Ok(()) };
        let l = &mut self.runs;
        l.all = views::runs(scope, true).page(db, LIST_CAP, 0)?;
        l.shown = if l.only_variant { views::runs(scope, false).page(db, LIST_CAP, 0)? } else { l.all.clone() };
        if !l.primed {
            l.seen_max = table_ids(&l.all).max().unwrap_or(0);
            l.primed = true;
        }
        l.fresh = table_ids(&l.all).filter(|id| *id > l.seen_max).count();
        self.rebuild_runs();
        Ok(())
    }

    fn rebuild_runs(&mut self) {
        let l = &mut self.runs;
        let key = l.rows.rows.get(l.state.sel).map(|r| r.key.clone());
        l.rows = lists::run_rows(&l.shown, l.seen_max, &l.filter);
        l.state.reselect(&l.rows.rows, key.as_deref());
    }

    fn load_remarks(&mut self) -> Result<()> {
        let (Some(db), Some(scope)) = (self.store.db(), &self.scope) else { return Ok(()) };
        let l = &mut self.remarks;
        l.table = views::remarks(scope, None, REMARK_KINDS[l.kind % REMARK_KINDS.len()], None).page(db, LIST_CAP, 0)?;
        l.loaded = true;
        self.rebuild_remarks();
        Ok(())
    }

    fn rebuild_remarks(&mut self) {
        let l = &mut self.remarks;
        let key = l.rows.rows.get(l.state.sel).map(|r| r.key.clone());
        l.rows = lists::remark_rows(&l.table, &self.short, &l.filter);
        l.state.reselect(&l.rows.rows, key.as_deref());
    }

    fn load_structs(&mut self) -> Result<()> {
        let (Some(db), Some(scope)) = (self.store.db(), &self.scope) else { return Ok(()) };
        let l = &mut self.structs;
        let key = l.rows.rows.get(l.state.sel).map(|r| r.key.clone());
        let grep = (!l.filter.is_empty()).then_some(l.filter.as_str());
        l.rows = lists::struct_rows(&views::records(scope, grep).page(db, LIST_CAP, 0)?, &self.short);
        l.state.reselect(&l.rows.rows, key.as_deref());
        l.loaded = true;
        Ok(())
    }

    /// Run a loader; a failed read marks the report busy and is retried on the next tick.
    fn guard(&mut self, result: Result<()>) {
        if let Err(e) = result {
            self.store.mark_busy(format!("{e:#}"));
        }
    }

    fn set_view(&mut self, view: View) {
        if view != self.view {
            // Leaving a list acknowledges what was new in it.
            match self.view {
                View::Findings => {
                    self.findings.known.extend(table_ids(&self.findings.all));
                    self.findings.fresh = 0;
                    self.rebuild_findings();
                }
                View::Runs => {
                    self.runs.seen_max = self.runs.seen_max.max(table_ids(&self.runs.all).max().unwrap_or(0));
                    self.runs.fresh = 0;
                    self.rebuild_runs();
                }
                _ => {}
            }
        }
        self.view = view;
        self.input = None;
        self.preview_key.clear();
        let loaded = match view {
            View::Functions => self.fns.loaded,
            View::Remarks => self.remarks.loaded,
            View::Structs => self.structs.loaded,
            View::Findings | View::Runs => true,
        };
        if !loaded {
            let r = self.load_view(view);
            self.guard(r);
        }
    }

    pub(crate) fn rows(&self) -> &Rows {
        match self.view {
            View::Functions => &self.fns.rows,
            View::Findings => &self.findings.rows,
            View::Runs => &self.runs.rows,
            View::Remarks => &self.remarks.rows,
            View::Structs => &self.structs.rows,
        }
    }

    pub(crate) fn list_state(&mut self) -> &mut ListState {
        match self.view {
            View::Functions => &mut self.fns.state,
            View::Findings => &mut self.findings.state,
            View::Runs => &mut self.runs.state,
            View::Remarks => &mut self.remarks.state,
            View::Structs => &mut self.structs.state,
        }
    }

    pub(crate) fn filter(&self) -> &str {
        match self.view {
            View::Functions => &self.fns.filter,
            View::Findings => &self.findings.filter,
            View::Runs => &self.runs.filter,
            View::Remarks => &self.remarks.filter,
            View::Structs => &self.structs.filter,
        }
    }

    fn set_filter(&mut self, value: String) {
        match self.view {
            View::Functions => {
                self.fns.filter = value;
                let r = self.load_functions();
                self.guard(r);
            }
            View::Findings => {
                self.findings.filter = value;
                self.rebuild_findings();
            }
            View::Runs => {
                self.runs.filter = value;
                self.rebuild_runs();
            }
            View::Remarks => {
                self.remarks.filter = value;
                self.rebuild_remarks();
            }
            View::Structs => {
                self.structs.filter = value;
                let r = self.load_structs();
                self.guard(r);
            }
        }
    }

    // ------------------------------------------------------------------------------ keys

    pub fn handle_key(&mut self, key: Key) {
        self.flash = None;
        if let Some(scroll) = self.help {
            self.help = match key {
                Key::Down => Some(scroll + 1),
                Key::Up => Some(scroll.saturating_sub(1)),
                Key::PgDn => Some(scroll + 10),
                Key::PgUp => Some(scroll.saturating_sub(10)),
                Key::Home => Some(0),
                Key::Char('q') | Key::Ctrl('c') => {
                    self.quit = true;
                    None
                }
                _ => None,
            };
            return;
        }
        if self.input.is_some() {
            self.input_key(key);
            return;
        }
        match key {
            Key::Char('q') | Key::Ctrl('c') => self.quit = true,
            Key::Char('?') => self.help = Some(0),
            Key::Char('r') | Key::Ctrl('l') => {
                self.refresh(true);
                if self.flash.is_none() {
                    self.flash = Some(match &self.store.health {
                        Health::Live => ("report re-read".to_string(), S::Dim),
                        Health::Busy(why) => (format!("report busy, will retry: {why}"), S::Warning),
                        Health::Missing(why) => (why.clone(), S::Warning),
                    });
                }
            }
            Key::Char('v') => self.cycle_variant(1),
            Key::Char('V') => self.cycle_variant(-1),
            Key::Char('b') => self.cycle_binary(1),
            Key::Char('B') => self.cycle_binary(-1),
            Key::Char(c @ '1'..='5') => {
                self.stack.clear();
                self.set_view(View::ALL[c as usize - '1' as usize]);
            }
            _ => match self.stack.last_mut() {
                Some(screen) => match key {
                    Key::Char('/') => {
                        let from = screen.pane_mut().cursor;
                        self.input = Some(Input { text: String::new(), before: String::new(), find_from: Some(from) });
                    }
                    Key::Char(c @ ('n' | 'N')) => {
                        if self.find.is_empty() {
                            self.flash = Some(("nothing to repeat: / searches this pane".to_string(), S::Dim));
                        } else {
                            let from = screen.pane_mut().cursor;
                            let found = screen.pane_mut().find(&self.find, from, c == 'n', false);
                            self.flash = Some(Self::find_report(&self.find, found));
                        }
                    }
                    _ => match screen.handle_key(key) {
                        Outcome::Back => {
                            self.stack.pop();
                        }
                        Outcome::Do(action) => self.perform(action),
                        Outcome::Handled | Outcome::Ignored => self.sync_pane_order(),
                    },
                },
                None => self.list_key(key),
            },
        }
    }

    fn find_report(needle: &str, found: Option<(usize, usize)>) -> (String, S) {
        match found {
            Some((nth, total)) => (format!("match {nth}/{total} for \"{needle}\"  (n next, N previous)"), S::Dim),
            None => (format!("no line in this pane contains \"{needle}\""), S::Warning),
        }
    }

    /// Keys while `/` is searching the focused pane: the cursor follows the text.
    fn find_key(&mut self, key: Key, from: usize) {
        let Some(input) = self.input.as_mut() else { return };
        match key {
            Key::Enter => {
                self.find = std::mem::take(&mut input.text);
                self.input = None;
                let from = self.stack.last_mut().map_or(0, |s| s.pane_mut().cursor);
                let found = self.stack.last_mut().and_then(|s| s.pane_mut().find(&self.find, from, true, true));
                if !self.find.is_empty() {
                    self.flash = Some(Self::find_report(&self.find, found));
                }
                return;
            }
            Key::Esc => {
                self.input = None;
                if let Some(screen) = self.stack.last_mut() {
                    screen.pane_mut().move_to(from);
                }
                return;
            }
            Key::Backspace => {
                if input.text.pop().is_none() {
                    self.input = None;
                    return;
                }
            }
            Key::Ctrl('u') => input.text.clear(),
            Key::Ctrl('c') => {
                self.quit = true;
                return;
            }
            Key::Char(c) if !c.is_control() => input.text.push(c),
            _ => return,
        }
        let needle = input.text.clone();
        if let Some(screen) = self.stack.last_mut() {
            let pane = screen.pane_mut();
            if pane.find(&needle, from, true, true).is_none() {
                pane.move_to(from);
            }
        }
    }

    fn input_key(&mut self, key: Key) {
        if let Some(from) = self.input.as_ref().and_then(|i| i.find_from) {
            self.find_key(key, from);
            return;
        }
        let Some(input) = self.input.as_mut() else { return };
        match key {
            Key::Enter => {
                self.input = None;
                return;
            }
            Key::Esc => {
                let before = std::mem::take(&mut input.before);
                self.input = None;
                self.set_filter(before);
                return;
            }
            Key::Backspace => {
                if input.text.pop().is_none() {
                    self.input = None;
                    return;
                }
            }
            Key::Ctrl('u') => input.text.clear(),
            Key::Ctrl('c') => {
                self.quit = true;
                return;
            }
            Key::Char(c) if !c.is_control() => input.text.push(c),
            _ => return,
        }
        // The list follows the text as it is typed.
        let value = input.text.clone();
        self.set_filter(value);
    }

    fn list_key(&mut self, key: Key) {
        let len = self.rows().len();
        let page = self.list_state().page();
        match key {
            Key::Down => self.list_state().move_by(1, len),
            Key::Up => self.list_state().move_by(-1, len),
            Key::PgDn => self.list_state().move_by(page, len),
            Key::PgUp => self.list_state().move_by(-page, len),
            Key::Home => self.list_state().move_by(isize::MIN / 2, len),
            Key::End => self.list_state().move_by(isize::MAX / 2, len),
            Key::ShiftDown => self.preview.scroll_by(3),
            Key::ShiftUp => self.preview.scroll_by(-3),
            Key::Tab | Key::Right => self.set_view(View::ALL[(self.view.index() + 1) % 5]),
            Key::BackTab | Key::Left => self.set_view(View::ALL[(self.view.index() + 4) % 5]),
            Key::Enter => self.open_selected(),
            Key::Char('/') => {
                let text = self.filter().to_string();
                self.input = Some(Input { before: text.clone(), text, find_from: None });
            }
            Key::Esc | Key::Backspace => {
                if !self.filter().is_empty() {
                    self.set_filter(String::new());
                    self.flash = Some(("filter cleared".to_string(), S::Dim));
                }
            }
            Key::Char(c @ ('s' | 'S')) if self.view == View::Functions => {
                let n = SORTS.len();
                self.fns.sort = (self.fns.sort + if c == 's' { 1 } else { n - 1 }) % n;
                // A new order starts at its top; following the old selection would land
                // somewhere arbitrary in it.
                self.fns.restart = true;
                let r = self.load_functions();
                self.guard(r);
            }
            Key::Char('a') if self.view == View::Functions => {
                self.fns.all_code = !self.fns.all_code;
                let r = self.load_functions();
                self.guard(r);
            }
            Key::Char('a') if self.view == View::Runs => {
                self.runs.only_variant = !self.runs.only_variant;
                let r = self.load_runs();
                self.guard(r);
            }
            Key::Char(c @ ('f' | 'F')) if self.view == View::Findings => {
                // all -> each facet present in the report -> all
                let l = &mut self.findings;
                let n = l.facets.len() + 1;
                let at = l.facet.as_ref().and_then(|f| l.facets.iter().position(|x| x == f)).map_or(0, |i| i + 1);
                let next = (at + if c == 'f' { 1 } else { n - 1 }) % n;
                l.facet = if next == 0 { None } else { l.facets.get(next - 1).cloned() };
                let r = self.load_findings();
                self.guard(r);
            }
            Key::Char(c @ ('f' | 'F')) if self.view == View::Remarks => {
                let n = REMARK_KINDS.len();
                self.remarks.kind = (self.remarks.kind + if c == 'f' { 1 } else { n - 1 }) % n;
                let r = self.load_remarks();
                self.guard(r);
            }
            _ => {}
        }
    }

    fn cycle_variant(&mut self, delta: isize) {
        let Some(scope) = &self.scope else { return };
        let n = self.variants.len();
        if n < 2 {
            self.flash = Some(("this revision has only one variant".to_string(), S::Dim));
            return;
        }
        let at = self.variants.iter().position(|v| *v == scope.variant).unwrap_or(0);
        let next = (at as isize + delta).rem_euclid(n as isize) as usize;
        self.switch_variant(self.variants[next].clone());
    }

    fn switch_variant(&mut self, name: String) {
        self.variant_choice = Some(name.clone());
        self.binary_choice = None;
        self.refresh(true);
        if self.flash.is_none() {
            self.flash = Some((format!("variant {name}"), S::Dim));
        }
    }

    fn cycle_binary(&mut self, delta: isize) {
        let Some(binary) = &self.binary else { return };
        let n = self.binaries.len();
        if n < 2 {
            self.flash = Some(("this variant has only one binary".to_string(), S::Dim));
            return;
        }
        let at = self.binaries.iter().position(|p| *p == binary.path).unwrap_or(0);
        let next = (at as isize + delta).rem_euclid(n as isize) as usize;
        self.binary_choice = Some(self.binaries[next].clone());
        self.refresh(true);
    }

    // --------------------------------------------------------------------------- actions

    fn open_selected(&mut self) {
        let sel = self.list_state().sel;
        let Some(row) = self.rows().rows.get(sel).cloned() else { return };
        match self.view {
            View::Functions => {
                let addr = row.cells.get(8).cloned().unwrap_or_default();
                let label = row.cells.first().cloned().unwrap_or_default();
                self.perform(Action::Function { spec: addr, label, variant: None, profile: None });
            }
            View::Findings => {
                let Ok(id) = row.key.parse::<i64>() else { return };
                let seen = row.cells.get(7).and_then(|s| s.parse::<i64>().ok()).map(|n| (row.cells[6].clone(), n));
                self.push(Screen::Doc(Box::new(DocScreen::new(DocKind::Finding { id, data: None, seen }))));
            }
            View::Runs => {
                if let Ok(id) = row.key.parse::<i64>() {
                    self.perform(Action::Run(id));
                }
            }
            View::Remarks => {
                let function = row.raw.get(3).and_then(|c| c.as_str()).map(|s| s.to_string());
                let loc = row.raw.get(4).map(|c| c.show()).unwrap_or_default();
                let at = text::split_loc(&loc);
                self.perform(Action::Location {
                    function,
                    file: at.map(|(f, _)| f.to_string()),
                    line: at.map(|(_, l)| l),
                });
            }
            View::Structs => {
                let name = row.cells.first().cloned().unwrap_or_default();
                self.perform(Action::Struct(name));
            }
        }
    }

    fn push(&mut self, screen: Screen) {
        if self.stack.len() >= STACK_CAP {
            self.stack.remove(0);
        }
        self.stack.push(screen);
    }

    fn find_function(&self, spec: &str) -> Result<FunctionRef, String> {
        let (Some(db), Some(binary)) = (self.store.db(), &self.binary) else {
            return Err(if self.binary_msg.is_empty() { "no binary is indexed for this variant".to_string() } else { self.binary_msg.clone() });
        };
        views::find_function(db, binary.id, spec).map_err(|e| format!("{e:#}"))
    }

    pub(crate) fn perform(&mut self, action: Action) {
        match action {
            Action::Finding(id) => {
                let seen = self.findings.rows.rows.iter().find(|r| r.key == id.to_string()).and_then(|r| {
                    Some((r.cells.get(6)?.clone(), r.cells.get(7)?.parse::<i64>().ok()?))
                });
                self.push(Screen::Doc(Box::new(DocScreen::new(DocKind::Finding { id, data: None, seen }))));
            }
            Action::Run(id) => {
                let samples_col = self.runs.all.col("samples").unwrap_or(9);
                let samples = self
                    .runs
                    .all
                    .rows
                    .iter()
                    .find(|r| r.first().and_then(|c| c.as_i64()) == Some(id))
                    .and_then(|r| r.get(samples_col).and_then(|c| c.as_i64()));
                self.push(Screen::Doc(Box::new(DocScreen::new(DocKind::Run { id, data: None, inlined: false, samples }))));
            }
            Action::Struct(name) => self.push(Screen::Doc(Box::new(DocScreen::new(DocKind::Struct { name, data: None })))),
            Action::Function { spec, label, variant, profile } => {
                if let (Some(wanted), Some(scope)) = (&variant, &self.scope) {
                    if *wanted != scope.variant {
                        // Profile rows belong to the variant that was profiled.
                        self.switch_variant(wanted.clone());
                    }
                }
                match self.find_function(&spec) {
                    Ok(f) => {
                        let mut screen = FunctionScreen::new(f, None, self.pane_order);
                        screen.pin_profile(profile);
                        self.push(Screen::Function(Box::new(screen)));
                    }
                    Err(why) => self.flash = Some((format!("cannot open {label}: {why}"), S::Warning)),
                }
            }
            Action::Location { function, file, line } => self.open_location(function, file, line),
            Action::Address(_) => {}
        }
    }

    /// Open a source location: inside its function when the current binary has it (and
    /// the location is in that function's file), else as a plain file.
    fn open_location(&mut self, function: Option<String>, file: Option<String>, line: Option<i64>) {
        if let Some(name) = &function {
            if let Ok(f) = self.find_function(name) {
                let in_its_file = match (&file, &f.file) {
                    (Some(wanted), Some(have)) => wanted == have,
                    (None, _) => true,
                    (Some(_), None) => false,
                };
                if in_its_file {
                    if let Some(Screen::Function(top)) = self.stack.last_mut() {
                        if top.f.addr == f.addr && top.f.binary_id == f.binary_id {
                            if let Some(line) = line {
                                top.go_to_line(line);
                            }
                            return;
                        }
                    }
                    self.push(Screen::Function(Box::new(FunctionScreen::new(f, line, self.pane_order))));
                    return;
                }
            }
        }
        match file {
            Some(file) if std::path::Path::new(&file).is_file() => self.push(Screen::File(FileScreen::new(file, line))),
            Some(file) => {
                self.flash = Some((format!("cannot open {}: no such file on this machine", self.short.path(&file)), S::Warning));
            }
            None => {
                let what = function.unwrap_or_else(|| "this frame".to_string());
                self.flash = Some((format!("no source location recorded for {what}"), S::Warning));
            }
        }
    }
}
