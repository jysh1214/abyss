//! abyss-tui: the terminal UI over the abyss report.
//!
//! It shows what the CLI shows, through the same named queries (`abyss_db::views`), to a
//! person sitting next to an agent: findings, runs, profiles, optimization remarks, struct
//! layouts, and functions with source, disassembly and pseudo-C side by side. There is no
//! analysis in this crate; machine code is read through `abyss-decomp`.
//!
//! The application is a state machine ([`App`]): keys in, frames out. [`run`] drives it on
//! the real terminal, [`dump`] drives it headless and returns the last frame as text.

mod app;
mod code;
mod docs;
mod draw;
mod function;
mod keys;
mod layout;
mod lists;
mod pane;
pub mod queries;
mod screens;
mod store;
mod text;
mod theme;
mod ui;

pub use app::App;
pub use keys::Key;

use abyss_db::project::Project;
use anyhow::{Context, Result};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct TuiOptions {
    /// None = latest
    pub revision: Option<String>,
    /// None = default variant (plain, else most recent)
    pub variant: Option<String>,
    /// None = the variant's executable
    pub binary: Option<String>,
    /// File holding the user's pane arrangement. `run` reads it and writes it when the
    /// user rearranges panes; `dump` only reads it. None = the default arrangement, and
    /// nothing is read or written.
    pub layout_file: Option<std::path::PathBuf>,
}

/// How often the report is checked for changes while the UI is idle.
const REFRESH_EVERY: Duration = Duration::from_secs(2);

/// True while the real terminal is in raw mode on the alternate screen.
static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);

fn restore_terminal() {
    if TERMINAL_ACTIVE.swap(false, Ordering::SeqCst) {
        let _ = crossterm::terminal::disable_raw_mode();
        let _ = crossterm::execute!(std::io::stdout(), crossterm::terminal::LeaveAlternateScreen, crossterm::cursor::Show);
    }
}

/// Installed once per process: a panic first gives the terminal back (so the message is
/// readable and the shell usable), and panics caught inside guarded library calls stay quiet.
fn install_panic_hook() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if code::in_guard() {
                return;
            }
            restore_terminal();
            previous(info);
        }));
    });
}

/// Gives the terminal back on every way out of [`run`], including `?` and unwinding.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

/// Run the interactive UI on the current terminal until the user quits.
pub fn run(project: &Project, opts: &TuiOptions) -> Result<()> {
    use crossterm::event::{self, Event};
    use std::io::IsTerminal;

    if !std::io::stdout().is_terminal() {
        anyhow::bail!("the UI needs a terminal on stdout (for a text frame use `dump`)");
    }
    install_panic_hook();
    let mut app = App::new(project, opts);
    app.set_persist_layout(true);

    crossterm::terminal::enable_raw_mode().context("switching the terminal to raw mode")?;
    TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
    let _guard = TerminalGuard;
    // The alternate screen is cleared here rather than with `Terminal::clear`, which asks
    // the terminal for its cursor position and fails where nothing answers that query.
    crossterm::execute!(
        std::io::stdout(),
        crossterm::terminal::EnterAlternateScreen,
        crossterm::cursor::Hide,
        crossterm::terminal::Clear(crossterm::terminal::ClearType::All)
    )
    .context("entering the alternate screen")?;
    let mut terminal =
        Terminal::new(ratatui::backend::CrosstermBackend::new(std::io::stdout())).context("setting up the terminal")?;

    // SIGTERM and SIGHUP end the loop like `q` does, so the terminal is given back. (Ctrl-C
    // arrives as a key in raw mode.)
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let handlers: Vec<_> = [signal_hook::consts::SIGTERM, signal_hook::consts::SIGHUP]
        .into_iter()
        .filter_map(|signal| signal_hook::flag::register(signal, std::sync::Arc::clone(&stop)).ok())
        .collect();

    let mut last_refresh = Instant::now();
    let mut refresh_every = REFRESH_EVERY;
    let mut dirty = true;
    while !app.should_quit() && !stop.load(Ordering::Relaxed) {
        if dirty {
            // While keys are still queued (key repeat), skip what is slow to load for a
            // row that is about to scroll away, and draw in full once the input is quiet.
            let pending = event::poll(Duration::ZERO)?;
            app.set_hurried(pending);
            terminal.draw(|frame| app.draw(frame))?;
            dirty = pending;
        }
        let wait = refresh_every.saturating_sub(last_refresh.elapsed()).min(Duration::from_millis(250));
        if event::poll(wait)? {
            // One event per frame: what a key does can depend on what the frame before it
            // loaded and laid out (`dump` draws after every key for the same reason).
            match event::read()? {
                Event::Key(k) => {
                    if let Some(key) = keys::from_event(&k) {
                        app.handle_key(key);
                        dirty = true;
                    }
                }
                Event::Resize(..) => dirty = true,
                _ => {}
            }
        }
        if last_refresh.elapsed() >= refresh_every {
            let started = Instant::now();
            dirty |= app.refresh(false);
            // A report that is slow to re-read (a very large binary) is re-read less often,
            // so the UI never spends more than about a tenth of its time refreshing.
            refresh_every = (started.elapsed() * 10).clamp(REFRESH_EVERY, Duration::from_secs(60));
            last_refresh = Instant::now();
        }
    }
    for id in handlers {
        signal_hook::low_level::unregister(id);
    }
    Ok(())
}

fn frame_text(terminal: &Terminal<TestBackend>) -> String {
    let buffer = terminal.backend().buffer();
    let area = buffer.area;
    let mut out = String::new();
    for y in area.y..area.bottom() {
        let mut line = String::new();
        let mut skip = 0usize;
        for x in area.x..area.right() {
            if skip > 0 {
                // The cell is covered by the wide character before it.
                skip -= 1;
                continue;
            }
            let symbol = buffer.cell((x, y)).map(|c| c.symbol()).unwrap_or(" ");
            line.push_str(symbol);
            skip = text::width(symbol).saturating_sub(1);
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

impl App {
    /// Draw one frame at `width`x`height` and return it as plain text, one line per row,
    /// trailing spaces trimmed.
    pub fn frame(&mut self, width: u16, height: u16) -> Result<String> {
        let mut terminal = Terminal::new(TestBackend::new(width.max(1), height.max(1)))?;
        terminal.draw(|frame| self.draw(frame))?;
        Ok(frame_text(&terminal))
    }
}

/// Headless: build the UI at `width`x`height`, feed it `keys`, and return the final frame as
/// plain text (one line per terminal row, trailing spaces trimmed). Used by tests, and by
/// agents that want to see exactly what the human sees. `keys` is a whitespace-separated list:
/// printable characters stand for themselves; named keys are `enter esc tab backtab up down
/// left right pgup pgdn home end space backspace`; `text:hello` types the string `hello`.
pub fn dump(project: &Project, opts: &TuiOptions, keys: &str, width: u16, height: u16) -> Result<String> {
    let script = keys::parse(keys)?;
    install_panic_hook();
    let mut app = App::new(project, opts);
    let mut terminal = Terminal::new(TestBackend::new(width.max(1), height.max(1)))?;
    // Draw after every key, as the interactive loop does: page sizes and lazily loaded
    // panes depend on what was last on screen.
    terminal.draw(|frame| app.draw(frame))?;
    for key in script {
        if app.should_quit() {
            break;
        }
        app.handle_key(key);
        terminal.draw(|frame| app.draw(frame))?;
    }
    Ok(frame_text(&terminal))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_gives_the_terminal_back_once() {
        install_panic_hook();
        // As if the UI were on screen: the hook must run the restore, exactly once.
        TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
        let result = std::thread::spawn(|| panic!("simulated failure inside the UI loop")).join();
        assert!(result.is_err());
        assert!(!TERMINAL_ACTIVE.load(Ordering::SeqCst), "the panic hook restores the terminal");
        // A panic caught inside a guarded library call is not the UI going down.
        TERMINAL_ACTIVE.store(true, Ordering::SeqCst);
        let caught: Result<(), String> = code::guarded("the decompiler", || panic!("bad input"));
        assert_eq!(caught.unwrap_err(), "the decompiler failed unexpectedly: bad input");
        assert!(TERMINAL_ACTIVE.load(Ordering::SeqCst), "a guarded panic leaves the terminal alone");
        TERMINAL_ACTIVE.store(false, Ordering::SeqCst);
    }
}
