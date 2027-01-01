//! The read-only handle on the report, kept open across refreshes. The report is written
//! by other processes while the UI runs, so every failure here is a state to show and
//! retry, never an error that ends the UI.

use crate::queries;
use abyss_db::project::Project;
use abyss_db::Db;
use std::path::PathBuf;
use std::time::Duration;

/// A read must not freeze the UI: a locked report is retried on the next tick instead.
const BUSY_TIMEOUT: Duration = Duration::from_millis(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// The last read worked.
    Live,
    /// There is no usable report (yet); the text says why.
    Missing(String),
    /// The report exists but the last read failed (locked by a writer, mid-rebuild).
    Busy(String),
}

pub struct Store {
    project: Project,
    path: PathBuf,
    db: Option<Db>,
    /// Device and inode of the open file, to notice a report that was deleted and rebuilt.
    ident: Option<(u64, u64)>,
    version: Option<i64>,
    pub health: Health,
}

fn file_ident(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino()))
}

impl Store {
    pub fn new(project: &Project) -> Store {
        Store {
            project: project.clone(),
            path: project.db_path(),
            db: None,
            ident: None,
            version: None,
            health: Health::Missing("the report is empty; run `abyss build -- <your build command>` first".into()),
        }
    }

    pub fn db(&self) -> Option<&Db> {
        self.db.as_ref()
    }

    /// Make sure a connection to the current report file is open, and say whether the
    /// report may have changed since the previous call.
    pub fn poll(&mut self) -> bool {
        let ident = file_ident(&self.path);
        if self.db.is_some() && ident != self.ident {
            // The file was removed or replaced: the open connection reads a dead inode.
            self.db = None;
            self.version = None;
        }
        if self.db.is_none() {
            match self.project.open_db_readonly() {
                Ok(db) => {
                    let _ = db.conn.busy_timeout(BUSY_TIMEOUT);
                    self.db = Some(db);
                    self.ident = ident;
                    self.version = None;
                }
                Err(e) => {
                    let was = std::mem::replace(&mut self.health, Health::Missing(format!("{e:#}")));
                    return was != self.health;
                }
            }
        }
        let Some(db) = self.db.as_ref() else { return false };
        match queries::data_version(db) {
            Ok(v) => {
                let changed = self.version != Some(v) || self.health != Health::Live;
                self.version = Some(v);
                changed
            }
            Err(e) => {
                self.health = Health::Busy(format!("{e:#}"));
                false
            }
        }
    }

    pub fn mark_live(&mut self) {
        self.health = Health::Live;
    }

    pub fn mark_busy(&mut self, why: String) {
        self.health = Health::Busy(why);
        // Forget the version so the next poll reports a change and everything is re-read.
        self.version = None;
    }
}
