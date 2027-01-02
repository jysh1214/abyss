//! abyss-db: the SQLite report. This crate is the only place that creates the schema, and
//! everything that reads the report (CLI, TUI) goes through the queries in [`views`].

pub mod project;
pub mod relocate;
pub mod views;

use anyhow::{bail, Context, Result};
use rusqlite::types::Value;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub use rusqlite;

/// Bumped whenever `schema.sql` changes incompatibly.
pub const SCHEMA_VERSION: i32 = 2;
const SCHEMA: &str = include_str!("schema.sql");
/// What version 2 added to version 1: the coverage tables.
const SCHEMA_COVERAGE: &str = include_str!("schema_cov.sql");

pub struct Db {
    pub conn: Connection,
    file_ids: RefCell<HashMap<String, i64>>,
    /// The directory the report file is in (`.abyss`); none for a report in memory.
    dir: Option<PathBuf>,
    /// The project root the report belongs to now, and the roots it was written under
    /// before (all without a trailing slash). Set when the report is opened for writing;
    /// see [`relocate::settle`].
    roots: RefCell<Option<(String, Vec<String>)>>,
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Db {
    /// Open the report for reading and writing, creating it if needed.
    pub fn open(path: &Path) -> Result<Db> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut db = Self::init(conn, true)?;
        db.dir = path.parent().map(Path::to_path_buf);
        Ok(db)
    }

    /// Open an existing report read-only (the TUI, and queries while a run is recording).
    pub fn open_readonly(path: &Path) -> Result<Db> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("opening {}", path.display()))?;
        let mut db = Self::init(conn, false)?;
        db.dir = path.parent().map(Path::to_path_buf);
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Db> {
        Self::init(Connection::open_in_memory()?, true)
    }

    fn init(conn: Connection, writable: bool) -> Result<Db> {
        // Writers may have to wait for each other (a run being stored while a build is
        // indexed); readers of a WAL database are almost never blocked, so they give up
        // quickly instead of freezing a UI.
        conn.busy_timeout(std::time::Duration::from_secs(if writable { 30 } else { 3 }))?;
        conn.pragma_update(None, "foreign_keys", true)?;
        let version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version == 0 {
            if !writable {
                bail!("the report is empty; run `abyss build` first");
            }
            // WAL lets readers (the TUI) keep working while a run is being recorded.
            let _: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
            conn.execute_batch(&format!(
                "BEGIN; {SCHEMA} {SCHEMA_COVERAGE} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
            ))
            .context("creating the report schema")?;
        } else if version == 1 {
            // A report from before coverage: everything in it is as it is now, only the
            // coverage tables are missing. A writer adds them; a reader (a copy of the
            // report on a read-only disk, say) goes without, and has no coverage to show.
            if writable {
                conn.execute_batch(&format!(
                    "BEGIN; {SCHEMA_COVERAGE} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))
                .context("adding the coverage tables to the report")?;
            }
        } else if version != SCHEMA_VERSION {
            bail!(
                "the report was written by an incompatible abyss (schema {version}, this build \
                 uses {SCHEMA_VERSION}); remove .abyss/report.db and rebuild"
            );
        }
        if writable {
            conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        Ok(Db { conn, file_ids: RefCell::new(HashMap::new()), dir: None, roots: RefCell::new(None) })
    }

    /// Does this report have the coverage tables? One written before abyss recorded
    /// coverage, opened read-only, does not.
    pub fn has_coverage(&self) -> bool {
        self.scalar_i64("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'cov_line'", &[])
            .ok()
            .flatten()
            .unwrap_or(0)
            > 0
    }

    /// Tell the report which project root it belongs to and which it had before.
    pub fn set_roots(&self, here: String, former: Vec<String>) {
        *self.roots.borrow_mut() = Some((here, former));
        self.file_ids.borrow_mut().clear();
    }

    /// A path as it is to be recorded: one under a root the project used to have is the
    /// same file under the root it has now. Binaries built before a move still name
    /// their sources by the old location, in their debug info.
    pub fn localize(&self, path: &str) -> String {
        if let Some((here, former)) = self.roots.borrow().as_ref() {
            for old in former {
                if let Some(rest) = path.strip_prefix(old.as_str()) {
                    if rest.is_empty() || rest.starts_with('/') {
                        return format!("{here}{rest}");
                    }
                }
            }
        }
        path.to_string()
    }

    /// The report directory (`.abyss`) this report is in, if it is a file on disk.
    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// Id for a source file path, inserting it on first use.
    pub fn file_id(&self, path: &str) -> Result<i64> {
        if let Some(id) = self.file_ids.borrow().get(path) {
            return Ok(*id);
        }
        let recorded = self.localize(path);
        if recorded != path {
            let id = self.file_id(&recorded)?;
            self.file_ids.borrow_mut().insert(path.to_string(), id);
            return Ok(id);
        }
        self.conn.execute("INSERT OR IGNORE INTO file(path) VALUES (?1)", params![path])?;
        let id: i64 =
            self.conn.query_row("SELECT id FROM file WHERE path = ?1", params![path], |r| r.get(0))?;
        self.file_ids.borrow_mut().insert(path.to_string(), id);
        Ok(id)
    }

    pub fn opt_file_id(&self, path: Option<&str>) -> Result<Option<i64>> {
        match path {
            Some(p) if !p.is_empty() => Ok(Some(self.file_id(p)?)),
            _ => Ok(None),
        }
    }

    pub fn ensure_revision(&self, label: &str) -> Result<i64> {
        self.conn.execute(
            "INSERT OR IGNORE INTO revision(label, created_at) VALUES (?1, ?2)",
            params![label, now()],
        )?;
        Ok(self.conn.query_row("SELECT id FROM revision WHERE label = ?1", params![label], |r| r.get(0))?)
    }

    pub fn ensure_variant(
        &self,
        revision_id: i64,
        name: &str,
        kind: &str,
        target: &str,
        flags: &str,
    ) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO variant(revision_id, name, kind, target, flags, built_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(revision_id, name) DO UPDATE SET kind = ?3, target = ?4, flags = ?5, built_at = ?6",
            params![revision_id, name, kind, target, flags, now()],
        )?;
        Ok(self.conn.query_row(
            "SELECT id FROM variant WHERE revision_id = ?1 AND name = ?2",
            params![revision_id, name],
            |r| r.get(0),
        )?)
    }

    /// Run a query and return every row.
    pub fn query(&self, sql: &str, args: &[Value]) -> Result<Table> {
        let mut stmt = self.conn.prepare(sql).with_context(|| format!("preparing: {sql}"))?;
        let cols: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
        let n = cols.len();
        let mut rows = Vec::new();
        let mut it = stmt.query(rusqlite::params_from_iter(args.iter()))?;
        while let Some(row) = it.next()? {
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                out.push(match row.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => Cell::Null,
                    rusqlite::types::ValueRef::Integer(v) => Cell::Int(v),
                    rusqlite::types::ValueRef::Real(v) => Cell::Real(v),
                    rusqlite::types::ValueRef::Text(t) => Cell::Text(String::from_utf8_lossy(t).into_owned()),
                    rusqlite::types::ValueRef::Blob(b) => Cell::Text(format!("<{} bytes>", b.len())),
                });
            }
            rows.push(out);
        }
        Ok(Table { cols, rows, more: 0 })
    }

    /// Run a query but return at most `limit` rows starting at `offset`; `Table::more`
    /// says how many further rows exist. Every listing an agent sees goes through this,
    /// so output size is bounded by construction.
    pub fn query_page(&self, sql: &str, args: &[Value], limit: usize, offset: usize) -> Result<Table> {
        let total: i64 = self
            .conn
            .query_row(
                &format!("SELECT count(*) FROM ({sql})"),
                rusqlite::params_from_iter(args.iter()),
                |r| r.get(0),
            )
            .with_context(|| format!("counting: {sql}"))?;
        let mut table = self.query(&format!("SELECT * FROM ({sql}) LIMIT {limit} OFFSET {offset}"), args)?;
        table.more = (total as usize).saturating_sub(offset + table.rows.len());
        Ok(table)
    }

    pub fn scalar_i64(&self, sql: &str, args: &[Value]) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(sql, rusqlite::params_from_iter(args.iter()), |r| r.get::<_, Option<i64>>(0))
            .optional()?
            .flatten())
    }

    pub fn scalar_text(&self, sql: &str, args: &[Value]) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(sql, rusqlite::params_from_iter(args.iter()), |r| r.get::<_, Option<String>>(0))
            .optional()?
            .flatten())
    }

    /// Insert a finding and its frames. Returns the new id.
    pub fn add_finding(&self, f: &NewFinding) -> Result<i64> {
        let file_id = self.opt_file_id(f.file.as_deref())?;
        // The same defect must get the same fingerprint wherever the project is: the
        // file is named the way it is recorded.
        let fingerprint = format!(
            "{}|{}|{}|{}|{}",
            f.facet,
            f.rule,
            f.file.as_deref().map(|p| self.localize(p)).unwrap_or_default(),
            f.line.unwrap_or(0),
            f.function.as_deref().unwrap_or("")
        );
        self.conn.execute(
            "INSERT INTO finding(facet, rule, severity, message, file_id, line, col, function,
                                 variant_id, run_id, fingerprint, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                f.facet,
                f.rule,
                f.severity,
                f.message,
                file_id,
                f.line,
                f.col,
                f.function,
                f.variant_id,
                f.run_id,
                fingerprint,
                f.detail.as_ref().map(|d| d.to_string())
            ],
        )?;
        let id = self.conn.last_insert_rowid();
        let mut counters: HashMap<&str, i64> = HashMap::new();
        for frame in &f.frames {
            let idx = counters.entry(frame.stack.as_str()).or_insert(0);
            let frame_file = self.opt_file_id(frame.file.as_deref())?;
            self.conn.execute(
                "INSERT INTO finding_frame(finding_id, stack, idx, function, file_id, line, addr, module, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    id,
                    frame.stack,
                    *idx,
                    frame.function,
                    frame_file,
                    frame.line,
                    frame.addr.map(|a| a as i64),
                    frame.module,
                    frame.note
                ],
            )?;
            *idx += 1;
        }
        Ok(id)
    }
}

#[derive(Debug, Clone, Default)]
pub struct NewFinding {
    pub facet: String,
    pub rule: String,
    pub severity: String,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<i64>,
    pub col: Option<i64>,
    pub function: Option<String>,
    pub variant_id: Option<i64>,
    pub run_id: Option<i64>,
    pub detail: Option<serde_json::Value>,
    pub frames: Vec<NewFrame>,
}

#[derive(Debug, Clone, Default)]
pub struct NewFrame {
    pub stack: String,
    pub function: Option<String>,
    pub file: Option<String>,
    pub line: Option<i64>,
    pub addr: Option<u64>,
    pub module: Option<String>,
    pub note: Option<String>,
}

// ---------------------------------------------------------------------------------------
// Query results
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

impl Cell {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Cell::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Cell::Text(s) => Some(s),
            _ => None,
        }
    }

    /// Text for display; NULL shows as `-`.
    pub fn show(&self) -> String {
        match self {
            Cell::Null => "-".to_string(),
            Cell::Int(v) => v.to_string(),
            Cell::Real(v) => {
                if v.fract() == 0.0 && v.abs() < 1e15 {
                    format!("{v:.1}")
                } else {
                    format!("{v:.2}")
                }
            }
            Cell::Text(s) => s.clone(),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Cell::Null => serde_json::Value::Null,
            Cell::Int(v) => serde_json::json!(v),
            Cell::Real(v) => serde_json::json!(v),
            Cell::Text(s) => serde_json::json!(s),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Table {
    pub cols: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
    /// Rows that exist beyond the ones returned.
    pub more: usize,
}

impl Table {
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn col(&self, name: &str) -> Option<usize> {
        self.cols.iter().position(|c| c == name)
    }

    /// Cell by row index and column name.
    pub fn get(&self, row: usize, name: &str) -> Option<&Cell> {
        let c = self.col(name)?;
        self.rows.get(row)?.get(c)
    }

    /// Aligned plain text: a header line, one line per row. Cells longer than `max_cell`
    /// characters are cut with `…` unless they are in the last column.
    pub fn render(&self, max_cell: usize) -> String {
        if self.cols.is_empty() {
            return String::new();
        }
        let n = self.cols.len();
        let clip = |s: &str, last: bool| -> String {
            let flat: String = s.chars().map(|c| if c == '\n' || c == '\t' { ' ' } else { c }).collect();
            if !last && flat.chars().count() > max_cell {
                let cut: String = flat.chars().take(max_cell.saturating_sub(1)).collect();
                format!("{cut}…")
            } else {
                flat
            }
        };
        let cells: Vec<Vec<String>> = self
            .rows
            .iter()
            .map(|r| r.iter().enumerate().map(|(i, c)| clip(&c.show(), i + 1 == n)).collect())
            .collect();
        let mut width: Vec<usize> = self.cols.iter().map(|c| c.chars().count()).collect();
        let mut numeric = vec![true; n];
        for (r, row) in self.rows.iter().enumerate() {
            for (i, cell) in row.iter().enumerate() {
                width[i] = width[i].max(cells[r][i].chars().count());
                if !matches!(cell, Cell::Int(_) | Cell::Real(_) | Cell::Null) {
                    numeric[i] = false;
                }
            }
        }
        let mut out = String::new();
        let line = |vals: &[String], out: &mut String| {
            let mut s = String::new();
            for (i, v) in vals.iter().enumerate() {
                if i > 0 {
                    s.push_str("  ");
                }
                let pad = width[i].saturating_sub(v.chars().count());
                if i + 1 == n && !numeric[i] {
                    s.push_str(v);
                } else if numeric[i] {
                    s.push_str(&" ".repeat(pad));
                    s.push_str(v);
                } else {
                    s.push_str(v);
                    s.push_str(&" ".repeat(pad));
                }
            }
            out.push_str(s.trim_end());
            out.push('\n');
        };
        line(&self.cols, &mut out);
        for row in &cells {
            line(row, &mut out);
        }
        if self.more > 0 {
            out.push_str(&format!("… {} more rows (raise --limit or use --offset)\n", self.more));
        }
        out
    }

    /// Array of objects keyed by column name, plus the `more` count.
    pub fn to_json(&self) -> serde_json::Value {
        let rows: Vec<serde_json::Value> = self
            .rows
            .iter()
            .map(|r| {
                let mut m = serde_json::Map::new();
                for (c, v) in self.cols.iter().zip(r.iter()) {
                    m.insert(c.clone(), v.to_json());
                }
                serde_json::Value::Object(m)
            })
            .collect();
        serde_json::json!({ "rows": rows, "more": self.more })
    }
}

pub fn text(v: impl Into<String>) -> Value {
    Value::Text(v.into())
}

pub fn int(v: i64) -> Value {
    Value::Integer(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_creates_and_pages() {
        let db = Db::open_in_memory().unwrap();
        let rev = db.ensure_revision("r1").unwrap();
        let v1 = db.ensure_variant(rev, "plain", "plain", "x86_64", "-g").unwrap();
        let v2 = db.ensure_variant(rev, "plain", "plain", "x86_64", "-g -O2").unwrap();
        assert_eq!(v1, v2);
        for i in 0..5 {
            db.file_id(&format!("/src/f{i}.c")).unwrap();
        }
        let t = db.query_page("SELECT id, path FROM file ORDER BY id", &[], 2, 1).unwrap();
        assert_eq!(t.rows.len(), 2);
        assert_eq!(t.more, 2);
        assert_eq!(t.get(0, "path"), Some(&Cell::Text("/src/f1.c".into())));
        assert!(t.render(40).contains("2 more rows"));
    }

    #[test]
    fn a_report_from_before_coverage_is_read_as_it_is_and_extended_when_written() {
        let dir = std::env::temp_dir().join(format!("abyss-schema-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.db");
        {
            // What abyss wrote before schema version 2.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(&format!("BEGIN; {SCHEMA} PRAGMA user_version = 1; COMMIT;")).unwrap();
            conn.execute("INSERT INTO revision(label, created_at) VALUES ('r1', 0)", []).unwrap();
        }
        // A reader takes it as it is: everything but coverage.
        let reader = Db::open_readonly(&path).unwrap();
        assert!(!reader.has_coverage());
        assert_eq!(reader.scalar_text("SELECT label FROM revision", &[]).unwrap().as_deref(), Some("r1"));
        drop(reader);
        // A writer adds the coverage tables and keeps what was there.
        let writer = Db::open(&path).unwrap();
        assert!(writer.has_coverage());
        assert_eq!(writer.scalar_i64("PRAGMA user_version", &[]).unwrap(), Some(SCHEMA_VERSION as i64));
        assert_eq!(writer.scalar_text("SELECT label FROM revision", &[]).unwrap().as_deref(), Some("r1"));
        assert_eq!(writer.scalar_i64("SELECT count(*) FROM cov_line", &[]).unwrap(), Some(0));
        drop(writer);
        // A report from a newer abyss is refused instead of misread.
        Connection::open(&path).unwrap().execute_batch(&format!("PRAGMA user_version = {};", SCHEMA_VERSION + 1)).unwrap();
        assert!(Db::open_readonly(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn findings_keep_frame_order_per_stack() {
        let db = Db::open_in_memory().unwrap();
        let id = db
            .add_finding(&NewFinding {
                facet: "asan".into(),
                rule: "heap-use-after-free".into(),
                severity: "error".into(),
                message: "m".into(),
                file: Some("/a.c".into()),
                line: Some(3),
                frames: vec![
                    NewFrame { stack: "access".into(), function: Some("f".into()), ..Default::default() },
                    NewFrame { stack: "freed".into(), function: Some("g".into()), ..Default::default() },
                    NewFrame { stack: "access".into(), function: Some("main".into()), ..Default::default() },
                ],
                ..Default::default()
            })
            .unwrap();
        let t = db
            .query(
                "SELECT stack, idx, function FROM finding_frame WHERE finding_id = ?1 ORDER BY stack, idx",
                &[int(id)],
            )
            .unwrap();
        let got: Vec<String> = t.rows.iter().map(|r| format!("{}{}{}", r[0].show(), r[1].show(), r[2].show())).collect();
        assert_eq!(got, ["access0f", "access1main", "freed0g"]);
    }
}
