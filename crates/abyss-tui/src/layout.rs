//! The user's arrangement of the function-detail panes, remembered between sessions.
//!
//! One small JSON file, `{"function_panes": ["facts", "source", "disassembly", "pseudo-c"]}`.
//! Anything unreadable or incomplete falls back to the default order: a layout file must
//! never be able to keep the UI from starting.

use crate::function::DEFAULT_ORDER;
use std::path::Path;

/// Names of the panes in the file, indexed by pane id.
const NAMES: [&str; 4] = ["facts", "source", "disassembly", "pseudo-c"];

/// The saved order (position -> pane id), or the default.
pub fn load(path: Option<&Path>) -> [usize; 4] {
    let Some(path) = path else { return DEFAULT_ORDER };
    let Ok(text) = std::fs::read_to_string(path) else { return DEFAULT_ORDER };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else { return DEFAULT_ORDER };
    let Some(list) = doc.get("function_panes").and_then(|v| v.as_array()) else { return DEFAULT_ORDER };
    let ids: Vec<usize> = list.iter().filter_map(|v| v.as_str()).filter_map(|name| NAMES.iter().position(|n| *n == name)).collect();
    // Every pane exactly once, or the file is not a layout.
    let mut order = [0usize; 4];
    if ids.len() != 4 || (0..4).any(|id| ids.iter().filter(|i| **i == id).count() != 1) {
        return DEFAULT_ORDER;
    }
    order.copy_from_slice(&ids);
    order
}

/// Write the order, keeping whatever else the file holds.
pub fn save(path: &Path, order: [usize; 4]) -> std::io::Result<()> {
    let mut doc = std::fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));
    let names: Vec<&str> = order.iter().map(|id| NAMES[*id % 4]).collect();
    doc["function_panes"] = serde_json::json!(names);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, format!("{}\n", serde_json::to_string_pretty(&doc).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_rejects_nonsense() {
        let dir = std::env::temp_dir().join(format!("abyss-tui-layout-{}", std::process::id()));
        let path = dir.join("nested").join("tui.json");
        assert_eq!(load(Some(&path)), DEFAULT_ORDER, "a missing file is the default");
        save(&path, [1, 3, 2, 0]).unwrap();
        assert_eq!(load(Some(&path)), [1, 3, 2, 0]);
        for bad in ["not json", "{}", r#"{"function_panes":["source","source","facts","pseudo-c"]}"#, r#"{"function_panes":["source"]}"#, r#"{"function_panes":["a","b","c","d"]}"#] {
            std::fs::write(&path, bad).unwrap();
            assert_eq!(load(Some(&path)), DEFAULT_ORDER, "{bad}");
        }
        // Other settings in the file survive a save.
        std::fs::write(&path, r#"{"something_else": 7}"#).unwrap();
        save(&path, [3, 2, 1, 0]).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("something_else") && text.contains("pseudo-c"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
