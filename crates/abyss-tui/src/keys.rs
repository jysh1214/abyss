//! Keys as the application sees them, independent of the terminal library, and the parser
//! for the key scripts that `dump` accepts.

use anyhow::{bail, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Ctrl(char),
    Enter,
    Esc,
    Tab,
    BackTab,
    Up,
    Down,
    Left,
    Right,
    /// Shift with the up / down arrow: scrolls the secondary (preview) pane.
    ShiftUp,
    ShiftDown,
    PgUp,
    PgDn,
    Home,
    End,
    Backspace,
}

const NAMED: &[(&str, Key)] = &[
    ("enter", Key::Enter),
    ("return", Key::Enter),
    ("esc", Key::Esc),
    ("escape", Key::Esc),
    ("tab", Key::Tab),
    ("backtab", Key::BackTab),
    ("up", Key::Up),
    ("down", Key::Down),
    ("left", Key::Left),
    ("right", Key::Right),
    ("shift-up", Key::ShiftUp),
    ("shift-down", Key::ShiftDown),
    ("pgup", Key::PgUp),
    ("pageup", Key::PgUp),
    ("pgdn", Key::PgDn),
    ("pgdown", Key::PgDn),
    ("pagedown", Key::PgDn),
    ("home", Key::Home),
    ("end", Key::End),
    ("space", Key::Char(' ')),
    ("backspace", Key::Backspace),
];

/// Parse a whitespace-separated key script: single printable characters stand for
/// themselves, named keys are `enter esc tab backtab up down left right shift-up shift-down
/// pgup pgdn home end space backspace`, `ctrl-x` is a control chord and `text:hello` types
/// `hello`.
pub fn parse(script: &str) -> Result<Vec<Key>> {
    let mut keys = Vec::new();
    for token in script.split_whitespace() {
        if let Some(text) = token.strip_prefix("text:") {
            keys.extend(text.chars().map(Key::Char));
            continue;
        }
        let mut chars = token.chars();
        if let (Some(c), None) = (chars.next(), chars.next()) {
            keys.push(Key::Char(c));
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if let Some((_, key)) = NAMED.iter().find(|(name, _)| *name == lower) {
            keys.push(*key);
            continue;
        }
        if let Some(rest) = lower.strip_prefix("ctrl-") {
            let mut chars = rest.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                keys.push(Key::Ctrl(c));
                continue;
            }
        }
        bail!(
            "unknown key `{token}` (named keys: enter esc tab backtab up down left right shift-up shift-down \
             pgup pgdn home end space backspace; ctrl-x; text:hello types a string; any single character is itself)"
        );
    }
    Ok(keys)
}

/// Translate a terminal key event. Returns `None` for keys the UI does not use.
pub fn from_event(event: &crossterm::event::KeyEvent) -> Option<Key> {
    use crossterm::event::{KeyCode, KeyEventKind, KeyModifiers};
    if event.kind == KeyEventKind::Release {
        return None;
    }
    let ctrl = event.modifiers.contains(KeyModifiers::CONTROL);
    let shift = event.modifiers.contains(KeyModifiers::SHIFT);
    Some(match event.code {
        KeyCode::Char(c) if ctrl => Key::Ctrl(c.to_ascii_lowercase()),
        KeyCode::Char(c) => Key::Char(c),
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        KeyCode::Tab if event.modifiers.contains(KeyModifiers::SHIFT) => Key::BackTab,
        KeyCode::Tab => Key::Tab,
        KeyCode::BackTab => Key::BackTab,
        KeyCode::Up if shift => Key::ShiftUp,
        KeyCode::Down if shift => Key::ShiftDown,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::Left => Key::Left,
        KeyCode::Right => Key::Right,
        KeyCode::PageUp => Key::PgUp,
        KeyCode::PageDown => Key::PgDn,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        KeyCode::Backspace => Key::Backspace,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripts_parse() {
        assert_eq!(parse("j enter esc").unwrap(), [Key::Char('j'), Key::Enter, Key::Esc]);
        assert_eq!(parse("/ text:ab space").unwrap(), [Key::Char('/'), Key::Char('a'), Key::Char('b'), Key::Char(' ')]);
        assert_eq!(parse("ctrl-d PgDn ?").unwrap(), [Key::Ctrl('d'), Key::PgDn, Key::Char('?')]);
        assert_eq!(parse("").unwrap(), []);
        assert_eq!(parse("shift-up Shift-Down left").unwrap(), [Key::ShiftUp, Key::ShiftDown, Key::Left]);
        assert!(parse("pagedwn").is_err());
    }
}
