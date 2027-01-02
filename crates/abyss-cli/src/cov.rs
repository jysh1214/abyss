//! Coverage: which lines, functions and branches the runs of a `cov` variant executed.
//!
//! A `cov` variant is built with clang's source-based coverage. Each run writes a raw
//! profile, which `llvm-profdata` and `llvm-cov` of the same LLVM turn into counts per
//! line; those go into the report, one set per run, so that runs can be looked at one by
//! one or together.

use crate::out::Out;
use crate::toolchain;
use abyss_db::project::Project;
use abyss_db::rusqlite::params;
use abyss_db::views::{self, Scope};
use abyss_db::{int, text, Cell, Db, Table};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The variable that tells the program where to write its counters. `%p` keeps the
/// files of several processes apart; `%c` makes the program update the file as it runs,
/// so the counts survive a crash, a timeout and a signal that ends the program.
pub fn profile_env(scratch: &Path) -> (String, String) {
    ("LLVM_PROFILE_FILE".into(), format!("{}/cov-%p%c.profraw", scratch.display()))
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Totals {
    pub lines: i64,
    pub lines_hit: i64,
    pub functions: i64,
    pub functions_hit: i64,
    pub branches: i64,
    pub branches_hit: i64,
}

impl Totals {
    pub fn text(&self) -> String {
        let pct = |hit: i64, all: i64| if all > 0 { 100.0 * hit as f64 / all as f64 } else { 0.0 };
        let mut s = format!(
            "{} of {} lines ({:.1}%), {} of {} functions",
            self.lines_hit,
            self.lines,
            pct(self.lines_hit, self.lines),
            self.functions_hit,
            self.functions
        );
        if self.branches > 0 {
            s.push_str(&format!(", {} of {} branch outcomes", self.branches_hit, self.branches));
        }
        s
    }
}

/// What `llvm-cov export -format=lcov` says about one source file.
#[derive(Debug, Default, PartialEq)]
struct FileCov {
    lines: BTreeMap<i64, i64>,
    /// line -> count of each way out of the conditions on it, in the order listed.
    branches: BTreeMap<i64, Vec<i64>>,
}

fn parse_lcov(text: &str) -> BTreeMap<String, FileCov> {
    let mut files: BTreeMap<String, FileCov> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("SF:") {
            current = Some(path.to_string());
            files.entry(path.to_string()).or_default();
            continue;
        }
        if line == "end_of_record" {
            current = None;
            continue;
        }
        let Some(file) = current.as_ref().and_then(|f| files.get_mut(f)) else { continue };
        if let Some(rest) = line.strip_prefix("DA:") {
            let mut it = rest.split(',');
            if let (Some(l), Some(n)) = (it.next().and_then(|v| v.parse().ok()), it.next().and_then(|v| v.parse::<f64>().ok())) {
                *file.lines.entry(l).or_insert(0) += n as i64;
            }
        } else if let Some(rest) = line.strip_prefix("BRDA:") {
            // line, block, branch, taken ("-" when the condition never ran)
            let parts: Vec<&str> = rest.split(',').collect();
            if let (Some(l), Some(taken)) = (parts.first().and_then(|v| v.parse::<i64>().ok()), parts.get(3)) {
                file.branches.entry(l).or_default().push(taken.parse::<f64>().map(|n| n as i64).unwrap_or(0));
            }
        }
    }
    files
}

/// A function as `llvm-cov export -format=text` lists it: where its body is and how
/// often it was entered.
#[derive(Debug, PartialEq)]
struct FnCov {
    name: String,
    file: String,
    line: i64,
    end_line: i64,
    count: i64,
}

fn parse_functions(json: &str) -> Result<Vec<FnCov>> {
    let doc: serde_json::Value = serde_json::from_str(json).context("reading what llvm-cov exported")?;
    let mut out = Vec::new();
    for data in doc["data"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        for f in data["functions"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            // The first region is the function's body, in its own file.
            let (Some(name), Some(file), Some(region)) =
                (f["name"].as_str(), f["filenames"][0].as_str(), f["regions"][0].as_array())
            else {
                continue;
            };
            let at = |k: usize| region.get(k).and_then(|v| v.as_i64()).unwrap_or(0);
            out.push(FnCov {
                name: name.to_string(),
                file: file.to_string(),
                line: at(0),
                end_line: at(2).max(at(0)),
                count: f["count"].as_f64().unwrap_or(0.0) as i64,
            });
        }
    }
    Ok(out)
}

fn tool(cmd: &mut Command, what: &str) -> Result<String> {
    let out = cmd.output().with_context(|| format!("running {what}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("{what} failed: {}", err.lines().last().unwrap_or("no message").trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// True for a file with coverage maps in it: something built as part of a `cov` variant.
fn has_coverage_map(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else { return false };
    let needle = b"__llvm_covmap";
    bytes.windows(needle.len()).any(|w| w == needle)
}

/// Read the raw profiles a run left in `scratch` and store what they say. `None` when
/// the run wrote none (the program was not built for coverage, or never started).
pub fn ingest(project: &Project, db: &Db, scope: &Scope, run_id: i64, program: &Path, scratch: &Path) -> Result<Option<Totals>> {
    let mut raws: Vec<PathBuf> = std::fs::read_dir(scratch)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    raws.retain(|p| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        name.starts_with("cov-") && name.ends_with(".profraw") && std::fs::metadata(p).map(|m| m.len() > 0).unwrap_or(false)
    });
    raws.sort();
    if raws.is_empty() {
        return Ok(None);
    }
    let tc = toolchain::resolve(project)?;
    let profdata = scratch.join("cov.profdata");
    tool(Command::new(tc.bin.join("llvm-profdata")).args(["merge", "-sparse", "-o"]).arg(&profdata).args(&raws), "llvm-profdata merge")?;

    // The program, and the project's own libraries that were built for coverage too.
    let mut objects: Vec<PathBuf> = vec![program.to_path_buf()];
    let others = db.query("SELECT path FROM binary WHERE variant_id = ?1", &[int(scope.variant_id)])?;
    for row in &others.rows {
        let path = PathBuf::from(row[0].show());
        if path != program && path.is_file() && has_coverage_map(&path) {
            objects.push(path);
        }
    }
    let export = |format: &str| -> Result<String> {
        let mut cmd = Command::new(tc.bin.join("llvm-cov"));
        cmd.arg("export").arg(format!("-format={format}")).arg(format!("-instr-profile={}", profdata.display())).arg(&objects[0]);
        for extra in &objects[1..] {
            cmd.arg("-object").arg(extra);
        }
        tool(&mut cmd, "llvm-cov export")
    };
    let files = parse_lcov(&export("lcov")?);
    let functions = parse_functions(&export("text")?)?;

    let mut totals = Totals::default();
    let tx = db.conn.unchecked_transaction()?;
    for (path, file) in &files {
        let file_id = db.file_id(path)?;
        for (line, count) in &file.lines {
            tx.execute("INSERT OR REPLACE INTO cov_line(run_id, file_id, line, count) VALUES (?1, ?2, ?3, ?4)", params![run_id, file_id, line, count])?;
            totals.lines += 1;
            totals.lines_hit += (*count > 0) as i64;
        }
        for (line, sides) in &file.branches {
            for (side, count) in sides.iter().enumerate() {
                tx.execute(
                    "INSERT OR REPLACE INTO cov_branch(run_id, file_id, line, side, count) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![run_id, file_id, line, side as i64, count],
                )?;
                totals.branches += 1;
                totals.branches_hit += (*count > 0) as i64;
            }
        }
    }
    for f in &functions {
        let file_id = db.file_id(&f.file)?;
        tx.execute(
            "INSERT OR REPLACE INTO cov_function(run_id, file_id, line, end_line, name, count) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![run_id, file_id, f.line, f.end_line, f.name, f.count],
        )?;
        totals.functions += 1;
        totals.functions_hit += (f.count > 0) as i64;
    }
    tx.commit()?;
    Ok(Some(totals))
}

/// The runs a view is about: the one named, or every run of the variant that recorded
/// coverage. Returns them as the inside of an SQL `IN (...)`.
fn runs_of(db: &Db, scope: &Scope, run: Option<i64>) -> Result<(String, usize)> {
    if !db.has_coverage() {
        bail!("this report was written before abyss recorded coverage, and is read-only here");
    }
    let ids: Vec<i64> = match run {
        Some(id) => {
            let n = db.scalar_i64("SELECT count(*) FROM cov_line WHERE run_id = ?1", &[int(id)])?.unwrap_or(0);
            if n == 0 {
                bail!("run {id} recorded no coverage (see `abyss runs`)");
            }
            vec![id]
        }
        None => db
            .query(
                "SELECT DISTINCT c.run_id FROM cov_line c JOIN run r ON r.id = c.run_id WHERE r.variant_id = ?1 ORDER BY 1",
                &[int(scope.variant_id)],
            )?
            .rows
            .iter()
            .filter_map(|r| r[0].as_i64())
            .collect(),
    };
    if ids.is_empty() {
        bail!(
            "no run of variant `{}` has recorded coverage yet: abyss run -V {} -- <program> [args]",
            scope.variant,
            scope.variant
        );
    }
    Ok((ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "), ids.len()))
}

/// The variant coverage views look at: the one named with -V, else `cov`.
fn scope_of(db: &Db, revision: Option<&str>, variant: Option<&str>) -> Result<Scope> {
    let name = variant.unwrap_or("cov");
    let scope = views::resolve_scope(db, revision, Some(name)).map_err(|e| match variant {
        Some(_) => e,
        None => anyhow!("there is no `cov` variant yet: abyss build -V cov -- <build command>, then abyss run -V cov -- <program>"),
    })?;
    if scope.kind != "cov" {
        bail!("variant `{}` is not built for coverage; use -V cov (or cov@riscv64)", scope.variant);
    }
    Ok(scope)
}

/// Counts per line, function and branch outcome, summed over the chosen runs.
fn summed(runs: &str) -> String {
    format!(
        "WITH l AS (SELECT file_id, line, sum(count) AS n FROM cov_line WHERE run_id IN ({runs}) GROUP BY file_id, line),
              f AS (SELECT file_id, line, max(end_line) AS end_line, name, sum(count) AS n FROM cov_function
                    WHERE run_id IN ({runs}) GROUP BY file_id, line, name),
              b AS (SELECT file_id, line, side, sum(count) AS n FROM cov_branch WHERE run_id IN ({runs})
                    GROUP BY file_id, line, side)"
    )
}

pub fn totals(db: &Db, runs: &str) -> Result<Totals> {
    let t = db.query(
        &format!(
            "{} SELECT (SELECT count(*) FROM l), (SELECT count(*) FROM l WHERE n > 0),
                       (SELECT count(*) FROM f), (SELECT count(*) FROM f WHERE n > 0),
                       (SELECT count(*) FROM b), (SELECT count(*) FROM b WHERE n > 0)",
            summed(runs)
        ),
        &[],
    )?;
    let v = |k: usize| t.rows.first().and_then(|r| r[k].as_i64()).unwrap_or(0);
    Ok(Totals { lines: v(0), lines_hit: v(1), functions: v(2), functions_hit: v(3), branches: v(4), branches_hit: v(5) })
}

fn header(out: &Out, scope: &Scope, run: Option<i64>, n_runs: usize, totals: &Totals) {
    if out.json {
        return;
    }
    let which = match run {
        Some(id) => format!("run {id}"),
        None if n_runs == 1 => "1 run".to_string(),
        None => format!("{n_runs} runs together"),
    };
    println!("coverage of {} ({which}): {}", scope.variant, totals.text());
}

/// `abyss cov`: one row per source file, the files with the most unexecuted lines first.
pub fn files(project: &Project, out: &Out, revision: Option<&str>, variant: Option<&str>, run: Option<i64>) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = scope_of(&db, revision, variant)?;
    let (runs, n) = runs_of(&db, &scope, run)?;
    header(out, &scope, run, n, &totals(&db, &runs)?);
    let q = views::Q::new(
        format!(
            "{} SELECT fl.path AS file,
                       count(*) AS lines,
                       sum(l.n = 0) AS missed,
                       round(100.0 * sum(l.n > 0) / count(*), 2) AS pct,
                       (SELECT count(*) FROM f WHERE f.file_id = fl.id) AS functions,
                       (SELECT count(*) FROM f WHERE f.file_id = fl.id AND f.n = 0) AS fn_missed,
                       (SELECT count(*) FROM b WHERE b.file_id = fl.id) AS branches,
                       (SELECT count(*) FROM b WHERE b.file_id = fl.id AND b.n = 0) AS br_missed
                FROM l JOIN file fl ON fl.id = l.file_id GROUP BY fl.id ORDER BY missed DESC, lines DESC, fl.path",
            summed(&runs)
        ),
        vec![],
    );
    out.query(&db, &q, "no source file has coverage")?;
    if !out.json {
        println!("\nnext: abyss cov fn --missed   |   abyss cov lines <function or file>");
    }
    Ok(())
}

/// `abyss cov fn`: one row per function, those with the most unexecuted lines first.
pub fn functions(
    project: &Project,
    out: &Out,
    revision: Option<&str>,
    variant: Option<&str>,
    run: Option<i64>,
    missed: bool,
    grep: Option<&str>,
) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = scope_of(&db, revision, variant)?;
    let (runs, n) = runs_of(&db, &scope, run)?;
    header(out, &scope, run, n, &totals(&db, &runs)?);
    let mut conditions = Vec::new();
    let mut args = Vec::new();
    if missed {
        conditions.push("f.n = 0".to_string());
    }
    if let Some(pattern) = grep {
        conditions.push("f.name LIKE ?1".to_string());
        args.push(text(format!("%{pattern}%")));
    }
    let filter = if conditions.is_empty() { String::new() } else { format!("WHERE {}", conditions.join(" AND ")) };
    let q = views::Q::new(
        format!(
            "{} SELECT f.name AS function, f.n AS calls,
                       (SELECT count(*) FROM l WHERE l.file_id = f.file_id AND l.line BETWEEN f.line AND f.end_line) AS lines,
                       (SELECT count(*) FROM l WHERE l.file_id = f.file_id AND l.line BETWEEN f.line AND f.end_line AND l.n = 0) AS missed,
                       fl.path || ':' || f.line AS at
                FROM f JOIN file fl ON fl.id = f.file_id {filter} ORDER BY missed DESC, lines DESC, f.name",
            summed(&runs)
        ),
        args,
    );
    let mut table = q.page(&db, out.rows(40), out.offset)?;
    for row in &mut table.rows {
        if let Cell::Text(name) = &mut row[0] {
            *name = abyss_elf::demangle(name);
        }
    }
    out.table(table, if missed { "every function was entered at least once" } else { "no function has coverage" });
    Ok(())
}

/// Where `spec` is: a function of the coverage data, or a source file (with an optional
/// first line). Returns (file id, file path, first line, last line, title).
fn place(db: &Db, runs: &str, spec: &str) -> Result<(i64, String, i64, i64, String)> {
    let by_name = db.query(
        &format!(
            "SELECT f.file_id, fl.path, f.line, max(f.end_line), f.name FROM cov_function f JOIN file fl ON fl.id = f.file_id
             WHERE f.run_id IN ({runs}) AND (f.name = ?1 OR f.name LIKE '%:' || ?1) GROUP BY f.file_id, f.line, f.name
             ORDER BY f.name = ?1 DESC LIMIT 1"
        ),
        &[text(spec)],
    )?;
    if let Some(r) = by_name.rows.first() {
        let name = abyss_elf::demangle(&r[4].show());
        return Ok((r[0].as_i64().unwrap_or(0), r[1].show(), r[2].as_i64().unwrap_or(1), r[3].as_i64().unwrap_or(1), name));
    }
    // file or file:line
    let (file, from) = match spec.rsplit_once(':') {
        Some((f, l)) if l.chars().all(|c| c.is_ascii_digit()) && !l.is_empty() => (f, l.parse::<i64>().unwrap_or(1)),
        _ => (spec, 1),
    };
    let by_file = db.query(
        &format!(
            "SELECT fl.id, fl.path FROM file fl WHERE fl.id IN (SELECT DISTINCT file_id FROM cov_line WHERE run_id IN ({runs}))
             AND (fl.path = ?1 OR fl.path LIKE '%/' || ?1) ORDER BY length(fl.path) LIMIT 2"
        ),
        &[text(file)],
    )?;
    match by_file.rows.as_slice() {
        [r] => Ok((r[0].as_i64().unwrap_or(0), r[1].show(), from, i64::MAX, r[1].show())),
        [] => bail!("`{spec}` is neither a function nor a source file with coverage (see `abyss cov` and `abyss cov fn`)"),
        _ => bail!("`{file}` matches more than one source file; give more of its path"),
    }
}

/// `abyss cov lines`: the lines of a function or a file that have code, with how often
/// each ran and how many of the ways out of its conditions were taken.
pub fn lines(
    project: &Project,
    out: &Out,
    revision: Option<&str>,
    variant: Option<&str>,
    run: Option<i64>,
    spec: &str,
    missed: bool,
) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = scope_of(&db, revision, variant)?;
    let (runs, _) = runs_of(&db, &scope, run)?;
    let (file_id, path, from, to, title) = place(&db, &runs, spec)?;
    let filter = if missed { "WHERE count = 0 OR br_missed > 0" } else { "" };
    let q = views::Q::new(
        format!(
            "{} SELECT * FROM (SELECT l.line, l.n AS count,
                       (SELECT count(*) FROM b WHERE b.file_id = l.file_id AND b.line = l.line) AS branches,
                       (SELECT count(*) FROM b WHERE b.file_id = l.file_id AND b.line = l.line AND b.n = 0) AS br_missed
                FROM l WHERE l.file_id = ?1 AND l.line BETWEEN ?2 AND ?3) {filter} ORDER BY line",
            summed(&runs)
        ),
        vec![int(file_id), int(from), int(to)],
    );
    let mut table = q.page(&db, out.rows(60), out.offset)?;
    // The source text, so the lines can be read without opening the file.
    let source: Vec<String> = out
        .places()
        .source(&path)
        .and_then(|p| std::fs::read(p).ok())
        .map(|bytes| String::from_utf8_lossy(&bytes).lines().map(|l| l.to_string()).collect())
        .unwrap_or_default();
    table.cols = vec!["line".into(), "count".into(), "branches".into(), "source".into()];
    let mut shown = Table { cols: table.cols.clone(), rows: Vec::new(), more: table.more };
    for row in &table.rows {
        let line = row[0].as_i64().unwrap_or(0);
        let (all, miss) = (row[2].as_i64().unwrap_or(0), row[3].as_i64().unwrap_or(0));
        // "1/2": one of the two ways out of the condition was taken.
        let branches = if all > 0 { Cell::Text(format!("{}/{all}", all - miss)) } else { Cell::Null };
        let text = source.get((line - 1).max(0) as usize).map(|l| l.trim_end().to_string()).unwrap_or_default();
        shown.rows.push(vec![row[0].clone(), row[1].clone(), branches, Cell::Text(text)]);
    }
    if !out.json {
        println!(
            "{}{}: how often each line ran (count 0: never); branches: ways out of its conditions that were taken",
            out.short(&title),
            if missed { ", what did not run" } else { "" }
        );
    }
    out.table(shown, if missed { "every line ran and every branch outcome was taken" } else { "no line with code here" });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lines_and_branches_of_an_lcov_export() {
        let text = "SF:/src/a.c\nFN:5,classify\nFNDA:5,classify\nDA:5,5\nDA:6,5\nDA:7,0\nBRDA:6,0,0,0\nBRDA:6,0,1,5\nBRDA:8,0,0,-\nLF:3\nLH:2\nend_of_record\nSF:/src/b.c\nDA:1,2\nend_of_record\n";
        let files = parse_lcov(text);
        assert_eq!(files.len(), 2);
        let a = &files["/src/a.c"];
        assert_eq!(a.lines.iter().map(|(l, n)| (*l, *n)).collect::<Vec<_>>(), [(5, 5), (6, 5), (7, 0)]);
        // Two ways out of the condition on line 6, one of them never taken; the
        // condition on line 8 never ran at all.
        assert_eq!(a.branches[&6], [0, 5]);
        assert_eq!(a.branches[&8], [0]);
        assert_eq!(files["/src/b.c"].lines[&1], 2);
    }

    #[test]
    fn reads_function_extents_of_a_json_export() {
        let json = r#"{"data":[{"files":[],"functions":[
            {"name":"classify","count":5,"filenames":["/src/a.c"],"regions":[[5,47,11,2,5,0,0,0],[6,9,6,14,5,0,0,0]]},
            {"name":"a.c:helper","count":0,"filenames":["/src/a.c"],"regions":[[12,44,12,61,0,0,0,0]]}
        ]}],"type":"llvm.coverage.json.export","version":"3.1.0"}"#;
        let fns = parse_functions(json).unwrap();
        assert_eq!(fns.len(), 2);
        assert_eq!(fns[0], FnCov { name: "classify".into(), file: "/src/a.c".into(), line: 5, end_line: 11, count: 5 });
        assert_eq!((fns[1].name.as_str(), fns[1].line, fns[1].end_line, fns[1].count), ("a.c:helper", 12, 12, 0));
    }

    #[test]
    fn totals_in_words() {
        let t = Totals { lines: 17, lines_hit: 14, functions: 3, functions_hit: 2, branches: 14, branches_hit: 8 };
        assert_eq!(t.text(), "14 of 17 lines (82.4%), 2 of 3 functions, 8 of 14 branch outcomes");
        let t = Totals { lines: 2, lines_hit: 2, functions: 1, functions_hit: 1, ..Default::default() };
        assert_eq!(t.text(), "2 of 2 lines (100.0%), 1 of 1 functions");
    }
}
