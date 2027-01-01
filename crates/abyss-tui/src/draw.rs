//! Drawing primitives and the two widgets everything is made of: a table list with a
//! selection, and a scrolling pane of lines. All writes are clipped to the buffer, so a
//! terminal of any size (including 1x1) cannot make them panic.

use crate::pane::{ranges_overlap, Pane, Span};
use crate::text;
use crate::theme::{Theme, S};
use abyss_db::Cell;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};

pub struct Canvas<'a> {
    pub buf: &'a mut Buffer,
    pub theme: Theme,
}

impl Canvas<'_> {
    /// Write `s` at (x, y) using at most `max` columns. Returns the columns used.
    pub fn put(&mut self, x: u16, y: u16, max: u16, s: &str, style: Style) -> u16 {
        let area = self.buf.area;
        if max == 0 || y < area.y || y >= area.bottom() || x < area.x || x >= area.right() {
            return 0;
        }
        let (end, _) = self.buf.set_stringn(x, y, s, max as usize, style);
        end.saturating_sub(x)
    }

    pub fn put_s(&mut self, x: u16, y: u16, max: u16, s: &str, style: S) -> u16 {
        let style = self.theme.style(style);
        self.put(x, y, max, s, style)
    }

    /// Fill a row segment with one character.
    pub fn rule(&mut self, x: u16, y: u16, w: u16, ch: &str, style: Style) {
        let right = self.buf.area.right().min(x.saturating_add(w));
        let mut cx = x;
        while cx < right {
            if self.put(cx, y, 1, ch, style) == 0 {
                break;
            }
            cx += 1;
        }
    }

    /// Replace the style of a row segment (used for the selection bar).
    pub fn restyle(&mut self, x: u16, y: u16, w: u16, style: Style) {
        let area = Rect::new(x, y, w, 1).intersection(self.buf.area);
        if area.width > 0 && area.height > 0 {
            self.buf.set_style(area, style);
        }
    }

    pub fn clear(&mut self, area: Rect) {
        let area = area.intersection(self.buf.area);
        for y in area.y..area.bottom() {
            for x in area.x..area.right() {
                if let Some(cell) = self.buf.cell_mut((x, y)) {
                    cell.reset();
                }
            }
        }
    }

    /// Spans on one row, skipping the first `skip` columns of the combined text. Returns
    /// (columns used, true if text was left over).
    pub fn spans(&mut self, x: u16, y: u16, max: u16, spans: &[Span], skip: usize, force: Option<Style>) -> (u16, bool) {
        let mut used = 0u16;
        let mut to_skip = skip;
        for sp in spans {
            let mut t = sp.text.as_str();
            if to_skip > 0 {
                let w = text::width(t);
                if w <= to_skip {
                    to_skip -= w;
                    continue;
                }
                t = text::skip_cols(t, to_skip);
                to_skip = 0;
            }
            if t.is_empty() {
                continue;
            }
            if used >= max {
                return (used, true);
            }
            let style = force.unwrap_or_else(|| self.theme.style(sp.style));
            let room = max - used;
            let n = self.put(x + used, y, room, t, style);
            used += n;
            if text::width(t) > n as usize {
                return (used, true);
            }
        }
        (used, false)
    }
}

/// The title row of a pane: a heavy rule when the pane has the focus, a light one when not
/// (focus must be visible without colour), the title on the left and a position on the right.
pub fn title_bar(c: &mut Canvas, area: Rect, title: &str, right: &str, focused: bool) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let (ch, rule_style, title_style) = if focused {
        ("━", c.theme.style(S::Accent), c.theme.style(S::AccentBold))
    } else {
        ("─", c.theme.style(S::Dim), c.theme.style(S::Plain))
    };
    c.rule(area.x, area.y, area.width, ch, rule_style);
    let w = area.width as usize;
    let right_w = if right.is_empty() { 0 } else { text::width(right) + 4 };
    if w > 6 {
        let room = w.saturating_sub(4 + right_w.min(w / 2));
        let shown = text::ellipsis(title, room);
        c.put(area.x + 2, area.y, (room + 2) as u16, &format!(" {shown} "), title_style);
    }
    if !right.is_empty() && w > right_w + 8 {
        let x = area.x + (w - right_w) as u16 + 1;
        c.put(x, area.y, right_w as u16, &format!(" {right} "), rule_style.remove_modifier(Modifier::DIM));
    }
}

/// `12/340` style position for a title bar.
pub fn position(cursor: usize, total: usize) -> String {
    if total == 0 {
        "0/0".to_string()
    } else {
        format!("{}/{}", cursor.min(total - 1) + 1, total)
    }
}

pub struct PaneLook<'a> {
    pub focused: bool,
    /// Draw a cursor row (false for passive previews).
    pub cursor: bool,
    /// Address ranges selected in another pane; lines that stand for them are marked.
    pub link: Option<&'a [(u64, u64)]>,
}

/// Draw the visible lines of a pane. Column 0 is the marker column: `▸` for the cursor and
/// `┃` for linked lines. Text cut at the right edge ends in `›`; text scrolled off the left
/// starts with `‹`.
pub fn draw_pane(c: &mut Canvas, area: Rect, pane: &mut Pane, look: &PaneLook) {
    let height = area.height as usize;
    if look.cursor {
        pane.ensure_visible(height);
    } else {
        pane.height = height;
        pane.top = pane.top.min(pane.lines.len().saturating_sub(height.max(1)));
    }
    if area.width < 2 || height == 0 {
        return;
    }
    let dim = c.theme.style(S::Dim);
    for row in 0..height {
        let idx = pane.top + row;
        let Some(line) = pane.lines.get(idx) else { break };
        let y = area.y + row as u16;
        let is_cursor = look.cursor && idx == pane.cursor;
        let linked = look.link.is_some_and(|l| !line.ranges.is_empty() && ranges_overlap(&line.ranges, l));
        let force = if is_cursor && look.focused {
            Some(c.theme.selected())
        } else if is_cursor {
            Some(c.theme.cursor_unfocused())
        } else {
            None
        };
        if let Some(style) = force {
            c.restyle(area.x, y, area.width, style);
        }
        let marker = if is_cursor {
            "▸"
        } else if linked {
            "┃"
        } else {
            " "
        };
        let marker_style = force.unwrap_or_else(|| c.theme.style(S::AccentBold));
        c.put(area.x, y, 1, marker, marker_style);
        let mut x = area.x + 1;
        let right = area.right();
        let gutter_force = force.or_else(|| linked.then(|| c.theme.style(S::AccentBold)));
        let (used, _) = c.spans(x, y, right - x, &line.gutter, 0, gutter_force);
        x += used;
        if x >= right {
            continue;
        }
        let text_force = force.or_else(|| linked.then(|| c.theme.style(S::Bold)));
        let room = right - x;
        let (_, more) = c.spans(x, y, room, &line.text, pane.hscroll, text_force);
        if more {
            c.put(right - 1, y, 1, "›", force.unwrap_or(dim));
        }
        if pane.hscroll > 0 && !line.text.is_empty() {
            c.put(x, y, 1, "‹", force.unwrap_or(dim));
        }
    }
}

// ------------------------------------------------------------------------------------ list

pub struct Column {
    pub title: &'static str,
    /// Narrowest useful width.
    pub min: usize,
    /// Widest it grows to fit its content.
    pub max: usize,
    pub right: bool,
    /// 0 is always shown; columns with higher numbers are hidden first when space is short.
    pub prio: u8,
    /// Takes whatever width is left.
    pub flex: bool,
    /// Long values keep their end (paths).
    pub keep_end: bool,
}

impl Column {
    pub const fn new(title: &'static str, min: usize, max: usize) -> Column {
        Column { title, min, max, right: false, prio: 0, flex: false, keep_end: false }
    }
    pub const fn right(mut self) -> Column {
        self.right = true;
        self
    }
    pub const fn prio(mut self, p: u8) -> Column {
        self.prio = p;
        self
    }
    pub const fn flex(mut self) -> Column {
        self.flex = true;
        self
    }
    pub const fn keep_end(mut self) -> Column {
        self.keep_end = true;
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct Row {
    /// Identity of the row across refreshes (keeps the selection on the same thing).
    pub key: String,
    pub cells: Vec<String>,
    pub styles: Vec<S>,
    /// One character left of the row: severity, "new since you last looked".
    pub mark: Option<(char, S)>,
    /// The query row this was made from.
    pub raw: Vec<Cell>,
}

#[derive(Debug, Default)]
pub struct Rows {
    pub rows: Vec<Row>,
    /// Content width of each column over all rows.
    pub widths: Vec<usize>,
    /// Rows that exist in the report but were not loaded.
    pub more: usize,
}

impl Rows {
    pub fn new(rows: Vec<Row>, more: usize) -> Rows {
        let n = rows.iter().map(|r| r.cells.len()).max().unwrap_or(0);
        let mut widths = vec![0usize; n];
        for r in &rows {
            for (i, c) in r.cells.iter().enumerate() {
                widths[i] = widths[i].max(text::width(c));
            }
        }
        Rows { rows, widths, more }
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }
}

#[derive(Debug, Default, Clone)]
pub struct ListState {
    pub sel: usize,
    pub top: usize,
    pub height: usize,
}

impl ListState {
    pub fn clamp(&mut self, len: usize) {
        self.sel = self.sel.min(len.saturating_sub(1));
        self.top = self.top.min(len.saturating_sub(1));
    }

    pub fn move_by(&mut self, delta: isize, len: usize) {
        let row = (self.sel as isize + delta).max(0) as usize;
        self.sel = row.min(len.saturating_sub(1));
    }

    pub fn page(&self) -> isize {
        self.height.saturating_sub(1).max(1) as isize
    }

    fn ensure_visible(&mut self, height: usize, len: usize) {
        self.height = height;
        self.clamp(len);
        if height == 0 {
            return;
        }
        let margin = (height / 4).min(2);
        if self.sel < self.top + margin {
            self.top = self.sel.saturating_sub(margin);
        }
        if self.sel + margin >= self.top + height {
            self.top = (self.sel + margin + 1).saturating_sub(height);
        }
        self.top = self.top.min(len.saturating_sub(height));
    }

    /// Select the row with `key` if it is still there, keeping its place on screen.
    pub fn reselect(&mut self, rows: &[Row], key: Option<&str>) {
        let offset = self.sel.saturating_sub(self.top);
        if let Some(i) = key.and_then(|k| rows.iter().position(|r| r.key == k)) {
            self.sel = i;
            self.top = i.saturating_sub(offset);
        }
        self.clamp(rows.len());
    }
}

/// Which columns fit in `width`, and how wide each is: `(column index, width)`.
/// Low-priority columns are dropped first; the flex column takes the remainder.
pub fn layout_columns(cols: &[Column], natural: &[usize], width: usize, sort_col: Option<usize>) -> Vec<(usize, usize)> {
    const GAP: usize = 2;
    const LEAD: usize = 3;
    // The sorted column's title carries a `▾`.
    let title = |i: usize| text::width(cols[i].title) + usize::from(sort_col == Some(i));
    let content = |i: usize| natural.get(i).copied().unwrap_or(0).max(title(i));
    let fit = |i: usize| content(i).clamp(cols[i].min, cols[i].max.max(cols[i].min));
    // A flex column may shrink to `min`, or to its content when that is narrower still.
    let least = |i: usize| if cols[i].flex { content(i).min(cols[i].min) } else { fit(i) };
    let mut shown: Vec<usize> = (0..cols.len()).collect();
    loop {
        let need: usize = LEAD + shown.iter().map(|&i| least(i)).sum::<usize>() + GAP * shown.len().saturating_sub(1);
        if need <= width {
            break;
        }
        // Drop the least important column that is still shown (the rightmost among equals).
        let Some(pos) = (0..shown.len()).filter(|&p| cols[shown[p]].prio > 0).max_by_key(|&p| (cols[shown[p]].prio, p)) else {
            break;
        };
        shown.remove(pos);
    }
    let fixed: usize = LEAD
        + shown.iter().filter(|&&i| !cols[i].flex).map(|&i| fit(i)).sum::<usize>()
        + GAP * shown.len().saturating_sub(1);
    let mut spare = width.saturating_sub(fixed);
    let mut flexes = shown.iter().filter(|&&i| cols[i].flex).count();
    let last = shown.last().copied();
    shown
        .into_iter()
        .map(|i| {
            if !cols[i].flex {
                return (i, fit(i));
            }
            let share = spare / flexes.max(1);
            // Only the last column soaks up all spare width; others stop at their content.
            let w = if Some(i) == last { share } else { share.min(content(i).min(cols[i].max.max(cols[i].min))) };
            let w = w.max(least(i).min(share.max(1)));
            spare = spare.saturating_sub(w);
            flexes = flexes.saturating_sub(1);
            (i, w)
        })
        .collect()
}

/// Draw a table list: a title row of column names, then the rows around the selection.
/// The selected row starts with `▸` and is drawn in reverse video.
pub fn draw_list(c: &mut Canvas, area: Rect, cols: &[Column], rows: &Rows, state: &mut ListState, sort_col: Option<usize>) {
    let body = area.height.saturating_sub(1) as usize;
    state.ensure_visible(body, rows.len());
    if area.width < 4 || area.height == 0 {
        return;
    }
    let layout = layout_columns(cols, &rows.widths, area.width as usize, sort_col);
    let right = area.right();
    let dim = c.theme.style(S::Dim);

    // Column titles.
    let mut x = area.x + 3;
    for (n, &(i, w)) in layout.iter().enumerate() {
        if x >= right {
            break;
        }
        let sorted = sort_col == Some(i);
        let title = if sorted { format!("{}▾", cols[i].title) } else { cols[i].title.to_string() };
        let title = text::ellipsis(&title, w);
        let pad = w.saturating_sub(text::width(&title));
        let style = if sorted { c.theme.style(S::Bold) } else { dim };
        let tx = if cols[i].right { x + pad as u16 } else { x };
        c.put(tx, area.y, right.saturating_sub(tx), &title, style);
        x = x.saturating_add(w as u16 + if n + 1 < layout.len() { 2 } else { 0 });
    }

    for line in 0..body {
        let idx = state.top + line;
        let Some(row) = rows.rows.get(idx) else { break };
        let y = area.y + 1 + line as u16;
        let selected = idx == state.sel;
        let force = selected.then(|| c.theme.selected());
        if let Some(style) = force {
            c.restyle(area.x, y, area.width, style);
            c.put(area.x, y, 1, "▸", style);
        }
        if let Some((ch, s)) = row.mark {
            let style = force.unwrap_or_else(|| c.theme.style(s));
            c.put(area.x + 1, y, 1, ch.encode_utf8(&mut [0u8; 4]), style);
        }
        let mut x = area.x + 3;
        for (n, &(i, w)) in layout.iter().enumerate() {
            if x >= right {
                break;
            }
            let cell = row.cells.get(i).map(String::as_str).unwrap_or("");
            let shown = if cols[i].keep_end { text::ellipsis_left(cell, w) } else { text::ellipsis(cell, w) };
            let pad = w.saturating_sub(text::width(&shown));
            let style = force.unwrap_or_else(|| c.theme.style(row.styles.get(i).copied().unwrap_or(S::Plain)));
            let tx = if cols[i].right { x + pad as u16 } else { x };
            c.put(tx, y, right.saturating_sub(tx), &shown, style);
            x = x.saturating_add(w as u16 + if n + 1 < layout.len() { 2 } else { 0 });
        }
    }
}

/// A message in the middle of an empty area: the explicit empty and error states.
pub fn message(c: &mut Canvas, area: Rect, lines: &[(String, S)]) {
    if area.width < 4 || area.height == 0 {
        return;
    }
    let room = area.width as usize - 4;
    let mut wrapped: Vec<(String, S)> = Vec::new();
    for (line, style) in lines {
        // Keep the indentation of command examples when wrapping.
        let flat = text::flat(line);
        let indent = flat.len() - flat.trim_start_matches(' ').len();
        for part in text::wrap(&flat, room.saturating_sub(indent)) {
            wrapped.push((format!("{}{part}", " ".repeat(indent)), *style));
        }
    }
    let top = area.y + (area.height.saturating_sub(wrapped.len() as u16)) / 3;
    for (i, (line, style)) in wrapped.iter().enumerate() {
        let y = top + i as u16;
        if y >= area.bottom() {
            break;
        }
        c.put_s(area.x + 2, y, area.width - 2, line, *style);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COLS: &[Column] = &[
        Column::new("name", 8, 30).flex(),
        Column::new("size", 4, 8).right(),
        Column::new("loc", 6, 20).prio(2),
        Column::new("addr", 6, 12).prio(3),
    ];

    #[test]
    fn columns_drop_by_priority() {
        let natural = [12, 5, 14, 8];
        let wide = layout_columns(COLS, &natural, 80, None);
        assert_eq!(wide.iter().map(|c| c.0).collect::<Vec<_>>(), [0, 1, 2, 3]);
        assert_eq!(wide.iter().map(|c| c.1).collect::<Vec<_>>(), [12, 5, 14, 8]);
        let tail_flex = [Column::new("id", 2, 6), Column::new("message", 10, 400).flex()];
        assert_eq!(layout_columns(&tail_flex, &[3, 30], 80, None), [(0, 3), (1, 72)]);
        let mid = layout_columns(COLS, &natural, 36, None);
        assert_eq!(mid.iter().map(|c| c.0).collect::<Vec<_>>(), [0, 1, 2]);
        let narrow = layout_columns(COLS, &natural, 20, None);
        assert_eq!(narrow.iter().map(|c| c.0).collect::<Vec<_>>(), [0, 1]);
        let tiny = layout_columns(COLS, &natural, 3, Some(1));
        assert_eq!(tiny.iter().map(|c| c.0).collect::<Vec<_>>(), [0, 1]);
    }

    #[test]
    fn selection_follows_the_key() {
        let rows: Vec<Row> = (0..50).map(|i| Row { key: format!("k{i}"), ..Row::default() }).collect();
        let mut st = ListState { sel: 20, top: 15, height: 10 };
        let mut shifted = rows.clone();
        shifted.insert(0, Row { key: "new".into(), ..Row::default() });
        st.reselect(&shifted, Some("k20"));
        assert_eq!((st.sel, st.top), (21, 16));
        st.reselect(&rows[..5], Some("gone"));
        assert_eq!(st.sel, 4);
        st.reselect(&[], None);
        assert_eq!((st.sel, st.top), (0, 0));
    }

    #[test]
    fn drawing_outside_the_buffer_is_ignored() {
        let mut buf = Buffer::empty(Rect::new(0, 0, 5, 2));
        let mut c = Canvas { buf: &mut buf, theme: Theme { color: false } };
        assert_eq!(c.put(10, 10, 5, "hello", Style::default()), 0);
        assert_eq!(c.put(3, 1, 10, "hello", Style::default()), 2);
        c.rule(0, 5, 100, "─", Style::default());
        c.restyle(0, 0, 100, Style::default());
        title_bar(&mut c, Rect::new(0, 0, 5, 1), "title", "1/2", true);
        let mut pane = Pane::default();
        draw_pane(&mut c, Rect::new(0, 0, 5, 2), &mut pane, &PaneLook { focused: true, cursor: true, link: None });
        let mut st = ListState::default();
        draw_list(&mut c, Rect::new(0, 0, 5, 2), COLS, &Rows::default(), &mut st, None);
    }
}
