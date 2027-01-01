//! A report that is read somewhere else than where it was written.
//!
//! The report names files by absolute path: the binaries it indexed and the sources they
//! were compiled from. That is right on the machine and in the directory of the build,
//! and wrong after `.abyss` has been copied to another machine or the project has been
//! moved. Two things make a copied `.abyss` directory readable anywhere:
//!
//! * **It carries what the views read.** Source files the report names, and binaries
//!   that live outside `.abyss`, are copied into it when they are indexed (`sources/`,
//!   `objects/`).
//! * **Recorded paths are mapped to this machine when a file is opened.** The report
//!   remembers the project root it was written under; [`Places`] turns a recorded path
//!   into the file that stands for it here.
//!
//! A report that is opened for writing in a new place is rewritten to that place once
//! ([`settle`]), so a project can also be moved and worked on further.

use crate::project::Project;
use crate::{text, Db};
use anyhow::Result;
use std::path::{Path, PathBuf};

/// Source files larger than this are not copied into the report directory.
const MAX_KEPT_SOURCE: u64 = 4 << 20;

fn is_regular(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file())
}

/// True if both paths name the same directory, whatever they are spelled like.
fn same_dir(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim_end_matches('/'), b.trim_end_matches('/'));
    if a == b {
        return true;
    }
    match (Path::new(a).canonicalize(), Path::new(b).canonicalize()) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// The project root the report's paths were written under: what it recorded, or for a
/// report older than that record, what the location of its binaries says.
fn recorded_root(db: &Db) -> Option<String> {
    if let Ok(Some(root)) = db.scalar_text("SELECT value FROM meta WHERE key = 'project_root'", &[]) {
        return Some(root);
    }
    let binary = db
        .scalar_text(
            "SELECT path FROM binary WHERE variant_id IS NOT NULL AND instr(path, '/.abyss/variants/') > 0
             ORDER BY id DESC LIMIT 1",
            &[],
        )
        .ok()??;
    binary.find("/.abyss/variants/").map(|at| binary[..at].to_string())
}

/// Roots the project had before the one the report records now. Binaries built then
/// still name their sources by those, so paths under them keep turning up.
fn former_roots(db: &Db) -> Vec<String> {
    db.scalar_text("SELECT value FROM meta WHERE key = 'former_roots'", &[])
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str::<Vec<String>>(&json).ok())
        .unwrap_or_default()
}

/// Where the files a report names are on this machine.
#[derive(Debug, Clone)]
pub struct Places {
    /// The project root here, with a trailing slash.
    root: String,
    /// The `.abyss` directory here.
    dir: PathBuf,
    /// The root the report was written under, with a trailing slash, when that is
    /// another directory than `root`.
    home: Option<String>,
    /// Roots the project had earlier, with a trailing slash.
    former: Vec<String>,
}

impl Places {
    /// For a project whose report is where it was written (or is not there yet).
    pub fn at(root: &Path) -> Places {
        Places {
            root: format!("{}/", root.to_string_lossy().trim_end_matches('/')),
            dir: root.join(".abyss"),
            home: None,
            former: Vec::new(),
        }
    }

    pub fn new(project: &Project, db: &Db) -> Places {
        let mut places = Places::at(&project.root);
        places.dir = project.dir.clone();
        places.home = recorded_root(db)
            .filter(|home| !same_dir(home, &places.root))
            .map(|home| format!("{}/", home.trim_end_matches('/')));
        places.former = former_roots(db)
            .iter()
            .map(|old| format!("{}/", old.trim_end_matches('/')))
            .filter(|old| old.len() > 1 && *old != places.root && Some(old) != places.home.as_ref())
            .collect();
        places
    }

    /// For the project a report on disk belongs to: the directory its `.abyss` is in.
    pub fn of_report(db: &Db) -> Option<Places> {
        let dir = db.dir()?;
        let project = Project { root: dir.parent()?.to_path_buf(), dir: dir.to_path_buf() };
        Some(Places::new(&project, db))
    }

    /// Like [`Places::new`], reading the report itself. A report that cannot be read is
    /// treated as one that has not moved.
    pub fn open(project: &Project) -> Places {
        match project.open_db_readonly() {
            Ok(db) => Places::new(project, &db),
            Err(_) => {
                let mut places = Places::at(&project.root);
                places.dir = project.dir.clone();
                places
            }
        }
    }

    /// True when the report was written under another project root than this one.
    pub fn moved(&self) -> bool {
        self.home.is_some()
    }

    /// Text with paths inside the project made relative to its root, for display. Paths
    /// under the root the report was written under are shortened the same way, so a
    /// report reads the same wherever it is.
    pub fn short(&self, text: &str) -> String {
        let mut out = text.to_string();
        for root in self.written_roots() {
            if root.len() > 1 && out.contains(root) {
                out = out.replace(root, "");
            }
        }
        out
    }

    /// The roots recorded paths may be under: the one the report records, then the ones
    /// the project had before.
    fn written_roots(&self) -> impl Iterator<Item = &str> {
        let recorded = self.home.as_deref().unwrap_or(&self.root);
        // Where the report is read in another place than it was written, paths of this
        // place can be in it too: what it shows must read the same either way.
        let here = self.home.is_some().then_some(self.root.as_str());
        std::iter::once(recorded).chain(here).chain(self.former.iter().map(String::as_str))
    }

    /// A recorded path relative to the project root, if it is inside the project.
    fn inside<'a>(&self, stored: &'a str) -> Option<&'a str> {
        self.written_roots().find_map(|root| stored.strip_prefix(root)).filter(|rel| !rel.is_empty())
    }

    /// Where the copy of a source file is kept inside the report directory.
    fn kept_source(&self, stored: &str) -> Option<PathBuf> {
        if !stored.starts_with('/') || stored.split('/').any(|part| part == "..") {
            return None;
        }
        Some(match self.inside(stored) {
            Some(rel) => self.dir.join("sources").join("root").join(rel),
            None => self.dir.join("sources").join("abs").join(stored.trim_start_matches('/')),
        })
    }

    fn kept_object(&self, build_id: &str) -> Option<PathBuf> {
        object_name(build_id).map(|name| self.dir.join("objects").join(name))
    }

    /// Candidates for a recorded path, best first.
    fn candidates(&self, stored: &str, kept: Option<PathBuf>) -> Vec<PathBuf> {
        let recorded = Some(PathBuf::from(stored));
        let order = match self.inside(stored) {
            // A file of the project, recorded where the project is: the file itself, and
            // the copy if that is gone.
            Some(_) if stored.starts_with(&self.root) => [recorded, kept, None],
            // A file of the project, recorded under a root the project had elsewhere:
            // its place in the project as it is here, then the copy that travelled with
            // the report. The recorded path comes last: here it is another project's
            // file, if it is anything.
            Some(rel) => [Some(PathBuf::from(&self.root).join(rel)), kept, recorded],
            // A file outside the project (a system header, a library). On another
            // machine the same path may hold another version, so the copy comes first.
            None if self.moved() => [kept, recorded, None],
            None => [recorded, kept, None],
        };
        // Last, the same file under the roots the project had before: on the machine it
        // was copied on, the original may still be there.
        let elsewhere = self.inside(stored).into_iter().flat_map(|rel| {
            self.home.iter().chain(self.former.iter()).map(move |root| Some(PathBuf::from(root).join(rel)))
        });
        let mut out: Vec<PathBuf> = Vec::new();
        for path in order.into_iter().chain(elsewhere).flatten() {
            if !out.contains(&path) {
                out.push(path);
            }
        }
        out
    }

    /// The source file a recorded path stands for on this machine, if there is one.
    pub fn source(&self, stored: &str) -> Option<PathBuf> {
        self.candidates(stored, self.kept_source(stored)).into_iter().find(|p| is_regular(p))
    }

    /// The files that may be the binary recorded as `stored`, best first, existing ones
    /// only. The caller checks the build id: a file of that name need not be that build.
    pub fn binary(&self, stored: &str, build_id: &str) -> Vec<PathBuf> {
        self.candidates(stored, self.kept_object(build_id)).into_iter().filter(|p| is_regular(p)).collect()
    }

    /// Copy the source files the report names into the report directory, so that it can
    /// be read where those files are not. Only files that changed since the last copy
    /// are copied again. Returns how many were.
    pub fn keep_sources(&self, db: &Db) -> Result<usize> {
        let rows = db.query("SELECT path FROM file", &[])?;
        let mut copied = 0;
        for row in &rows.rows {
            let stored = row[0].show();
            let source = Path::new(&stored);
            // What is inside the report directory travels with it already.
            if source.starts_with(&self.dir) {
                continue;
            }
            let Ok(meta) = std::fs::metadata(source) else { continue };
            if !meta.is_file() || meta.len() > MAX_KEPT_SOURCE {
                continue;
            }
            let Some(dest) = self.kept_source(&stored) else { continue };
            let current = std::fs::metadata(&dest).is_ok_and(|kept| {
                kept.len() == meta.len() && matches!((kept.modified(), meta.modified()), (Ok(k), Ok(m)) if k >= m)
            });
            if current {
                continue;
            }
            // Read and write instead of copying the file with its permissions: a copy of
            // a read-only header could not be replaced later.
            let Ok(bytes) = std::fs::read(source) else { continue };
            if write_atomically(&dest, &bytes).is_ok() {
                copied += 1;
            }
        }
        Ok(copied)
    }
}

/// File name for the kept copy of a binary, or `None` for a build id that is not usable
/// as one.
fn object_name(build_id: &str) -> Option<&str> {
    // Hex for a build id note, `fnv-...` for a binary without one.
    let plain = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    (!build_id.is_empty() && build_id.len() <= 128 && build_id.chars().all(plain)).then_some(build_id)
}

fn write_atomically(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, dest).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Keep a copy of a binary of the project in the report directory, under its build id.
/// A binary that is inside the report directory already is left where it is. Failing to
/// copy is not an error of the command that indexed the binary, so nothing is returned.
pub fn keep_binary(db: &Db, path: &Path, build_id: &str) {
    let (Some(dir), Some(name)) = (db.dir(), object_name(build_id)) else { return };
    // Compare real locations: either path may have been reached through a link.
    let inside = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    if inside(path).starts_with(inside(dir)) {
        return;
    }
    let dest = dir.join("objects").join(name);
    let (Ok(source), kept) = (std::fs::metadata(path), std::fs::metadata(&dest)) else { return };
    if kept.is_ok_and(|k| k.len() == source.len()) {
        return;
    }
    if std::fs::create_dir_all(dir.join("objects")).is_err() {
        return;
    }
    let tmp = dest.with_extension(format!("tmp{}", std::process::id()));
    if std::fs::copy(path, &tmp).is_ok() && std::fs::rename(&tmp, &dest).is_ok() {
        return;
    }
    let _ = std::fs::remove_file(&tmp);
}

/// Remove kept binaries whose build is no longer in the report.
pub fn drop_unused_objects(db: &Db) {
    let Some(dir) = db.dir() else { return };
    let Ok(entries) = std::fs::read_dir(dir.join("objects")) else { return };
    let Ok(known) = db.query("SELECT DISTINCT build_id FROM binary", &[]) else { return };
    let known: std::collections::HashSet<String> = known.rows.iter().map(|r| r[0].show()).collect();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !known.contains(&name) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Make a report that is opened for writing belong to the project root it is in.
///
/// A report that was written under another root (the project was moved, or copied) has
/// its recorded paths rewritten to this one, so that what is recorded from now on and
/// what was recorded before name the same files. Returns the root it was moved from.
pub fn settle(db: &Db, root: &Path) -> Result<Option<String>> {
    let here = root.to_string_lossy().trim_end_matches('/').to_string();
    if here.is_empty() {
        return Ok(None);
    }
    let noted = db.scalar_text("SELECT value FROM meta WHERE key = 'project_root'", &[])?;
    let from = recorded_root(db).map(|r| r.trim_end_matches('/').to_string()).filter(|old| !old.is_empty() && !same_dir(old, &here));
    let was = former_roots(db);
    let mut former: Vec<String> = was.iter().map(|r| r.trim_end_matches('/').to_string()).collect();
    former.extend(from.clone());
    former.retain(|old| !old.is_empty() && !same_dir(old, &here));
    former.dedup();
    // From here on, paths under a former root are recorded under this one.
    db.set_roots(here.clone(), former.clone());
    if from.is_none() && noted.as_deref() == Some(here.as_str()) && former == was {
        return Ok(None);
    }
    let tx = db.conn.unchecked_transaction()?;
    if let Some(old) = &from {
        let args = rusqlite::params![old, here];
        // Whole-path columns: the old root is a prefix.
        for (table, column) in [("file", "path"), ("binary", "path"), ("run_module", "path"), ("run", "cwd")] {
            tx.execute(
                &format!(
                    "UPDATE OR IGNORE {table} SET {column} = ?2 || substr({column}, length(?1) + 1)
                     WHERE {column} = ?1 OR substr({column}, 1, length(?1) + 1) = ?1 || '/'"
                ),
                args,
            )?;
        }
        // Columns that contain paths among other text.
        for (table, column) in [("run", "argv"), ("finding", "fingerprint"), ("finding_frame", "module")] {
            tx.execute(
                &format!(
                    "UPDATE OR IGNORE {table} SET {column} = replace({column}, ?1 || '/', ?2 || '/')
                     WHERE instr({column}, ?1 || '/') > 0"
                ),
                args,
            )?;
        }
    }
    for (key, value) in [("project_root", here), ("former_roots", serde_json::to_string(&former)?)] {
        tx.execute("INSERT INTO meta(key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = ?2", [text(key), text(value)])?;
    }
    tx.commit()?;
    Ok(from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("abyss-relocate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    fn write(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    /// A project at `root` with one source file, one binary inside `.abyss` and one
    /// outside, all named in its report.
    fn project_at(root: &Path) -> (Project, Db) {
        let project = Project::find_or_create(Some(root)).unwrap();
        write(&root.join("src/main.c"), "int main(void) { return 0; }\n");
        write(&root.join(".abyss/variants/plain/build/app"), "ELF inside");
        write(&root.join("out/tool"), "ELF outside");
        let db = project.open_db().unwrap();
        let text_of = |p: PathBuf| p.to_string_lossy().to_string();
        db.file_id(&text_of(root.join("src/main.c"))).unwrap();
        db.file_id("/nowhere/on/this/machine.c").unwrap();
        let revision = db.ensure_revision("r1").unwrap();
        let variant = db.ensure_variant(revision, "plain", "plain", "x86_64", "").unwrap();
        for (path, id) in [(root.join(".abyss/variants/plain/build/app"), "aa11"), (root.join("out/tool"), "bb22")] {
            db.conn
                .execute(
                    "INSERT INTO binary(variant_id, build_id, path, arch, kind, is_static, is_pie, has_dwarf, indexed_at)
                     VALUES (?1, ?2, ?3, 'x86_64', 'exe', 0, 1, 1, 0)",
                    rusqlite::params![variant, id, text_of(path.clone())],
                )
                .unwrap();
            keep_binary(&db, &path, id);
        }
        db.conn
            .execute(
                "INSERT INTO run(variant_id, kind, argv, cwd, started_at, status) VALUES (?1, 'gdb', ?2, ?3, 0, 'exited')",
                rusqlite::params![variant, format!("[\"{}/out/tool\",\"x\"]", root.display()), text_of(root.to_path_buf())],
            )
            .unwrap();
        (project, db)
    }

    #[test]
    fn at_home_files_are_read_where_they_are_and_copies_are_kept() {
        let root = scratch("home");
        let (project, db) = project_at(&root);
        let places = Places::new(&project, &db);
        assert!(!places.moved());
        let main = root.join("src/main.c");
        assert_eq!(places.source(&main.to_string_lossy()), Some(main.clone()));
        assert_eq!(places.source("/nowhere/on/this/machine.c"), None);

        // One source exists and is copied; a second call has nothing to do; a changed
        // file is copied again.
        assert_eq!(places.keep_sources(&db).unwrap(), 1);
        assert_eq!(places.keep_sources(&db).unwrap(), 0);
        let kept = root.join(".abyss/sources/root/src/main.c");
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "int main(void) { return 0; }\n");
        std::fs::write(&main, "int main(void) { return 1; } /* changed */\n").unwrap();
        assert_eq!(places.keep_sources(&db).unwrap(), 1);
        assert!(std::fs::read_to_string(&kept).unwrap().contains("changed"));

        // The binary outside the report directory has a copy; the one inside needs none.
        assert_eq!(std::fs::read_to_string(root.join(".abyss/objects/bb22")).unwrap(), "ELF outside");
        assert!(!root.join(".abyss/objects/aa11").exists());
        // When the file is gone, the copy stands in for it.
        std::fs::remove_file(root.join("out/tool")).unwrap();
        assert_eq!(places.binary(&root.join("out/tool").to_string_lossy(), "bb22"), vec![root.join(".abyss/objects/bb22")]);
        std::fs::remove_file(&main).unwrap();
        assert_eq!(places.source(&main.to_string_lossy()), Some(kept));

        // A build that is no longer in the report loses its copy.
        db.conn.execute("DELETE FROM binary WHERE build_id = 'bb22'", []).unwrap();
        drop_unused_objects(&db);
        assert!(!root.join(".abyss/objects/bb22").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_copied_report_directory_is_read_in_its_new_place() {
        let home = scratch("from");
        let (project, db) = project_at(&home);
        Places::new(&project, &db).keep_sources(&db).unwrap();
        drop(db);
        // Only `.abyss` travels; the project it came from is gone.
        let away = scratch("to");
        std::fs::rename(home.join(".abyss"), away.join(".abyss")).unwrap();
        std::fs::remove_dir_all(&home).unwrap();

        let project = Project::find(Some(&away)).unwrap();
        let db = project.open_db_readonly().unwrap();
        let places = Places::new(&project, &db);
        assert!(places.moved());
        let recorded = |rel: &str| format!("{}/{rel}", home.display());
        assert_eq!(places.source(&recorded("src/main.c")), Some(away.join(".abyss/sources/root/src/main.c")));
        assert_eq!(places.binary(&recorded(".abyss/variants/plain/build/app"), "aa11"), vec![away.join(".abyss/variants/plain/build/app")]);
        assert_eq!(places.binary(&recorded("out/tool"), "bb22"), vec![away.join(".abyss/objects/bb22")]);
        // Shown the same as at home: relative to the project.
        assert_eq!(places.short(&format!("{} and {}", recorded("src/main.c"), away.join("x.c").display())), "src/main.c and x.c");
        // Reading changed nothing in the report.
        assert_eq!(db.scalar_text("SELECT path FROM file ORDER BY id LIMIT 1", &[]).unwrap().unwrap(), recorded("src/main.c"));

        // With the sources beside it, as when the whole project was copied, those are read.
        write(&away.join("src/main.c"), "int main(void) { return 2; }\n");
        assert_eq!(places.source(&recorded("src/main.c")), Some(away.join("src/main.c")));
        let _ = std::fs::remove_dir_all(&away);
    }

    #[test]
    fn a_moved_project_is_rewritten_when_it_is_written_to() {
        let home = scratch("old");
        let (_, db) = project_at(&home);
        drop(db);
        let parent = scratch("new-parent");
        let away = parent.join("project");
        std::fs::rename(&home, &away).unwrap();

        let project = Project::find(Some(&away)).unwrap();
        let db = project.open_db().unwrap();
        let paths = |sql: &str| db.query(sql, &[]).unwrap().rows.iter().map(|r| r[0].show()).collect::<Vec<_>>();
        let here = away.to_string_lossy().to_string();
        assert_eq!(paths("SELECT path FROM file ORDER BY id"), [format!("{here}/src/main.c"), "/nowhere/on/this/machine.c".to_string()]);
        assert_eq!(paths("SELECT path FROM binary ORDER BY id"), [format!("{here}/.abyss/variants/plain/build/app"), format!("{here}/out/tool")]);
        assert_eq!(paths("SELECT cwd FROM run"), [here.clone()]);
        assert_eq!(paths("SELECT argv FROM run"), [format!("[\"{here}/out/tool\",\"x\"]")]);
        assert_eq!(paths("SELECT value FROM meta WHERE key = 'project_root'"), [here.clone()]);
        assert!(!Places::new(&project, &db).moved());

        // A binary built before the move still names its sources by the old root, in
        // its debug info. Such a path is recorded as the file it is now: one row per
        // file, and one fingerprint per defect, whichever root the path came with.
        let old = home.to_string_lossy().to_string();
        assert_eq!(paths("SELECT value FROM meta WHERE key = 'former_roots'"), [format!("[\"{old}\"]")]);
        let id_new = db.file_id(&format!("{here}/src/main.c")).unwrap();
        assert_eq!(db.file_id(&format!("{old}/src/main.c")).unwrap(), id_new);
        assert_eq!(db.file_id(&format!("{old}/src/late.c")).unwrap(), db.file_id(&format!("{here}/src/late.c")).unwrap());
        assert_eq!(db.localize(&format!("{old}-other/x.c")), format!("{old}-other/x.c"), "a sibling directory is not the project");
        let finding = |file: String| crate::NewFinding {
            facet: "asan".into(),
            rule: "heap-buffer-overflow".into(),
            severity: "error".into(),
            message: "m".into(),
            file: Some(file),
            line: Some(3),
            function: Some("f".into()),
            ..Default::default()
        };
        db.add_finding(&finding(format!("{old}/src/main.c"))).unwrap();
        db.add_finding(&finding(format!("{here}/src/main.c"))).unwrap();
        assert_eq!(paths("SELECT count(DISTINCT fingerprint) FROM finding"), ["1"]);
        assert_eq!(paths("SELECT count(*) FROM file WHERE instr(path, 'abyss-relocate-old') > 0"), ["0"]);
        // What was kept of a source while the project was at its old root is still found.
        let places = Places::new(&project, &db);
        assert_eq!(places.short(&format!("{old}/src/main.c:3")), "src/main.c:3");
        assert_eq!(places.source(&format!("{old}/src/main.c")), Some(away.join("src/main.c")));

        // Opening it again changes nothing more, and the former root is still known.
        drop(db);
        let db = project.open_db().unwrap();
        assert_eq!(settle(&db, &away).unwrap(), None);
        assert_eq!(db.localize(&format!("{old}/a.c")), format!("{here}/a.c"));
        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn a_report_without_the_record_tells_its_root_by_its_binaries() {
        let home = scratch("unmarked");
        let (_, db) = project_at(&home);
        // As written by a version that did not record the root.
        db.conn.execute("DELETE FROM meta WHERE key = 'project_root'", []).unwrap();
        assert_eq!(recorded_root(&db), Some(home.to_string_lossy().to_string()));
        drop(db);
        let away = scratch("unmarked-to");
        std::fs::rename(home.join(".abyss"), away.join(".abyss")).unwrap();
        let project = Project::find(Some(&away)).unwrap();
        let db = project.open_db_readonly().unwrap();
        let places = Places::new(&project, &db);
        assert!(places.moved());
        assert_eq!(
            places.binary(&format!("{}/.abyss/variants/plain/build/app", home.display()), "aa11"),
            vec![away.join(".abyss/variants/plain/build/app")]
        );
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&away);
    }

    #[test]
    fn odd_names_are_not_turned_into_paths() {
        let places = Places::at(Path::new("/p"));
        assert_eq!(places.kept_source("/p/a/../../etc/passwd"), None);
        assert_eq!(places.kept_source("relative.c"), None);
        assert_eq!(places.kept_source("/usr/include/stdio.h"), Some(PathBuf::from("/p/.abyss/sources/abs/usr/include/stdio.h")));
        assert_eq!(places.kept_object("../x"), None);
        assert_eq!(places.kept_object(""), None);
        // A binary without a build id note is known by a hash of its own.
        assert_eq!(places.kept_object("fnv-0ad955d2db02"), Some(PathBuf::from("/p/.abyss/objects/fnv-0ad955d2db02")));
    }
}
