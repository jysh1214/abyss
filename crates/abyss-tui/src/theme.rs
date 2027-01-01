//! The palette. Colours are the terminal's own ANSI colours on its default background, so
//! the UI follows the user's theme (dark or light). Every meaning a colour carries is also
//! carried by a character on screen (a marker, a tag, a heavier rule), so the UI stays
//! usable with `NO_COLOR` and in the plain-text frames that `dump` returns.

use ratatui::style::{Color, Modifier, Style};

/// Semantic styles. Code that builds content names a meaning, never a colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S {
    Plain,
    Bold,
    /// Secondary text: addresses, column titles, library frames.
    Dim,
    Error,
    Warning,
    /// Profile heat.
    Hot,
    /// The hottest places.
    Hotter,
    /// Focus, links, keys.
    Accent,
    AccentBold,
}

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub color: bool,
}

impl Theme {
    /// Colour unless `NO_COLOR` is set to a non-empty value (https://no-color.org).
    pub fn from_env() -> Theme {
        Theme { color: std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()) }
    }

    pub fn style(&self, s: S) -> Style {
        let base = Style::default();
        if self.color {
            match s {
                S::Plain => base,
                S::Bold => base.add_modifier(Modifier::BOLD),
                S::Dim => base.add_modifier(Modifier::DIM),
                S::Error => base.fg(Color::Red).add_modifier(Modifier::BOLD),
                S::Warning => base.fg(Color::Yellow),
                S::Hot => base.fg(Color::Magenta),
                S::Hotter => base.fg(Color::Magenta).add_modifier(Modifier::BOLD),
                S::Accent => base.fg(Color::Cyan),
                S::AccentBold => base.fg(Color::Cyan).add_modifier(Modifier::BOLD),
            }
        } else {
            match s {
                S::Plain => base,
                S::Bold | S::Hot | S::Accent => base.add_modifier(Modifier::BOLD),
                S::Dim => base.add_modifier(Modifier::DIM),
                S::Error => base.add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
                S::Warning => base.add_modifier(Modifier::UNDERLINED),
                S::Hotter | S::AccentBold => base.add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            }
        }
    }

    /// The row under the cursor in the focused pane: reverse video, never colour alone.
    pub fn selected(&self) -> Style {
        Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
    }

    /// The cursor row of a pane that does not have the focus.
    pub fn cursor_unfocused(&self) -> Style {
        Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
    }
}
