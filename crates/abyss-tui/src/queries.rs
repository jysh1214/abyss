//! Reads the TUI needs besides the shared report queries. The report queries themselves
//! live in `abyss_db::views`, where the CLI uses the same ones; what stays here only
//! serves the UI's own mechanics (staleness hints and change detection).

use abyss_db::{int, Db};
use anyhow::Result;

pub use abyss_db::views::{function_inline_sites, function_lines, run_output};

/// When a variant was last built (unix seconds), to tell that a source file is newer than
/// the facts shown next to it.
pub fn variant_built_at(db: &Db, variant_id: i64) -> Result<Option<i64>> {
    db.scalar_i64("SELECT built_at FROM variant WHERE id = ?1", &[int(variant_id)])
}

/// SQLite's change counter for this connection: it moves whenever another connection
/// commits, so an unchanged value means nothing needs to be re-queried.
pub fn data_version(db: &Db) -> Result<i64> {
    Ok(db.conn.query_row("PRAGMA data_version", [], |r| r.get(0))?)
}
