//! Commands that read the report: status, functions, findings, remarks, structs, source
//! lines, addresses, raw SQL.

use crate::out::Out;
use abyss_db::project::Project;
use abyss_db::views::{self, FnSort, Scope};
use abyss_db::{int, Db};
use anyhow::{anyhow, bail, Result};

pub struct Sel<'a> {
    pub revision: Option<&'a str>,
    pub variant: Option<&'a str>,
    pub binary: Option<&'a str>,
}

impl Sel<'_> {
    pub fn scope(&self, db: &Db) -> Result<Scope> {
        views::resolve_scope(db, self.revision, self.variant)
    }
}

pub fn status(project: &Project, out: &Out) -> Result<()> {
    let db = project.open_db_readonly()?;
    out.query(&db, &views::status(&db), "no builds recorded")?;
    Ok(())
}

pub fn binaries(project: &Project, sel: &Sel, out: &Out) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    out.query(&db, &views::binaries(&scope), "no binaries indexed for this variant")?;
    Ok(())
}

pub fn fn_list(project: &Project, sel: &Sel, out: &Out, grep: Option<&str>, sort: &str, all: bool) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    let binary = views::resolve_binary(&db, &scope, sel.binary)?;
    let sort = match sort {
        "addr" => FnSort::Addr,
        "size" => FnSort::Size,
        "name" => FnSort::Name,
        "cx" | "complexity" => FnSort::Complexity,
        "frame" => FnSort::Frame,
        "findings" => FnSort::Findings,
        "hot" => FnSort::Hot,
        other => bail!("unknown sort key `{other}` (addr, size, name, cx, frame, findings, hot)"),
    };
    let q = views::functions(&db, &scope, binary.id, grep, sort, !all)?;
    let n = out.query(
        &db,
        &q,
        "no functions match (functions without source location are hidden; add --all to include library code)",
    )?;
    if !out.json && n > 0 {
        println!(
            "({} of {}; cx = source complexity, frame = stack bytes, missed = missed optimizations, self_pct = latest profile)",
            scope.variant,
            out.short(&binary.path)
        );
    }
    Ok(())
}

pub fn fn_show(project: &Project, sel: &Sel, out: &Out, name: &str) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    let binary = views::resolve_binary(&db, &scope, sel.binary)?;
    let f = views::find_function(&db, binary.id, name)?;
    let facts = views::function_facts(&db, &scope, &f, out.rows(25))?;
    out.sections(
        &format!("function {} ({} @ {})", f.display, scope.variant, scope.revision),
        facts.sections,
        "nothing recorded for this function",
    );
    Ok(())
}

pub fn findings(
    project: &Project,
    sel: &Sel,
    out: &Out,
    facet: Option<&str>,
    function: Option<&str>,
    file: Option<&str>,
    run: Option<i64>,
) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    out.query(
        &db,
        &views::findings(&scope, facet, function, file, run),
        "no findings. Static findings come from a plain build; run-time findings from `abyss run` (use -V asan for memory errors).",
    )?;
    Ok(())
}

pub fn finding(project: &Project, out: &Out, id: i64) -> Result<()> {
    let db = project.open_db_readonly()?;
    let header = views::finding_header(id).all(&db)?;
    if header.is_empty() {
        bail!("no finding {id} (see `abyss findings`)");
    }
    let frames = views::finding_frames(id).page(&db, out.rows(60), out.offset)?;
    let mut sections = vec![("finding".to_string(), header)];
    if !frames.is_empty() {
        sections.push(("stacks".to_string(), frames));
    }
    out.sections(&format!("finding {id}"), sections, "");
    Ok(())
}

pub fn remarks(project: &Project, sel: &Sel, out: &Out, function: Option<&str>, kind: Option<&str>, pass: Option<&str>) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    out.query(
        &db,
        &views::remarks(&scope, function, kind, pass),
        "no optimization remarks (they are recorded for the plain variant)",
    )?;
    Ok(())
}

pub fn records(project: &Project, sel: &Sel, out: &Out, grep: Option<&str>) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    out.query(&db, &views::records(&scope, grep), "no structs recorded")?;
    Ok(())
}

pub fn record(project: &Project, sel: &Sel, out: &Out, name: &str) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    let header = views::records(&scope, Some(name)).all(&db)?;
    let fields = views::record_fields(&scope, name).page(&db, out.rows(200), out.offset)?;
    if fields.is_empty() {
        bail!("no struct named exactly `{name}` (see `abyss records --grep {name}`)");
    }
    let mut sections = Vec::new();
    let exact: Vec<_> = header.rows.iter().filter(|r| r[0].show() == name).cloned().collect();
    if !exact.is_empty() {
        sections.push(("layout".to_string(), abyss_db::Table { cols: header.cols.clone(), rows: exact, more: 0 }));
    }
    sections.push(("fields".to_string(), fields));
    out.sections(&format!("struct {name}"), sections, "");
    Ok(())
}

pub fn globals(project: &Project, sel: &Sel, out: &Out, grep: Option<&str>) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    out.query(&db, &views::globals(&scope, grep), "no global variables recorded")?;
    Ok(())
}

pub fn calls(project: &Project, sel: &Sel, out: &Out, function: &str, callers: bool, source: &str) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    if !matches!(source, "ast" | "ir-compile" | "ir-lto") {
        bail!("unknown call graph `{source}` (ast = as written, ir-compile = after optimization, ir-lto = whole program)");
    }
    out.query(
        &db,
        &views::calls(&scope, function, source, callers),
        "no call edges (names are linkage names; `ir-lto` needs an lto build)",
    )?;
    Ok(())
}

/// `abyss src file.c:42`
pub fn src(project: &Project, sel: &Sel, out: &Out, location: &str) -> Result<()> {
    let (file, line) = location
        .rsplit_once(':')
        .and_then(|(f, l)| l.parse::<i64>().ok().map(|l| (f, l)))
        .ok_or_else(|| anyhow!("expected file:line, e.g. `abyss src vec.c:34`"))?;
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    let sections = views::source_line_sections(&db, &scope, file, line, out.rows(20))?;
    let text = source_text(&db, out.places(), file, line);
    let heading = match text {
        Some(t) => format!("{file}:{line}  {t}"),
        None => format!("{file}:{line}"),
    };
    out.sections(&heading, sections, "nothing recorded for this line");
    Ok(())
}

/// The text of one source line, if the file or a kept copy of it is on this machine.
pub fn source_text(db: &Db, places: &abyss_db::relocate::Places, file_suffix: &str, line: i64) -> Option<String> {
    let path = db
        .scalar_text(
            "SELECT path FROM file WHERE path = ?1 OR path LIKE '%/' || ?1 ORDER BY length(path) LIMIT 1",
            &[abyss_db::text(file_suffix)],
        )
        .ok()??;
    let bytes = std::fs::read(places.source(&path)?).ok()?;
    String::from_utf8_lossy(&bytes).lines().nth((line - 1).max(0) as usize).map(|l| l.trim().to_string())
}

/// `abyss what 0x401136`
pub fn what(project: &Project, sel: &Sel, out: &Out, addr_text: &str) -> Result<()> {
    let hex = addr_text.trim_start_matches("0x").trim_start_matches("0X");
    let addr = u64::from_str_radix(hex, 16).map_err(|_| anyhow!("expected a hex address, e.g. 0x401136"))?;
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    let binary = views::resolve_binary(&db, &scope, sel.binary)?;
    let sections = views::address_sections(&db, binary.id, addr, out.rows(20))?;
    out.sections(
        &format!("{addr:#x} in {} ({})", binary.path, scope.variant),
        sections,
        "this address is not inside any indexed function or line range of that binary",
    );
    Ok(())
}

pub fn runs(project: &Project, sel: &Sel, out: &Out) -> Result<()> {
    let db = project.open_db_readonly()?;
    let scope = sel.scope(&db)?;
    out.query(&db, &views::runs(&scope, true), "no runs recorded (see `abyss run` and `abyss prof record`)")?;
    Ok(())
}

pub fn run_show(project: &Project, out: &Out, id: i64) -> Result<()> {
    let db = project.open_db_readonly()?;
    let header = views::run_header(id).all(&db)?;
    if header.is_empty() {
        bail!("no run {id} (see `abyss runs`)");
    }
    let mut sections = vec![("run".to_string(), header)];
    let output = views::run_output(id).all(&db)?;
    let modules = views::run_modules(id).page(&db, out.rows(30), 0)?;
    let scope_findings = db.query_page(
        "SELECT x.id, x.facet, x.rule, x.function, fl.path || ':' || x.line AS loc, x.message
         FROM finding x LEFT JOIN file fl ON fl.id = x.file_id WHERE x.run_id = ?1 ORDER BY x.id",
        &[int(id)],
        out.rows(30),
        0,
    )?;
    let probes = views::probes(id).all(&db)?;
    if !scope_findings.is_empty() {
        sections.push(("findings".to_string(), scope_findings));
    }
    if !probes.is_empty() {
        sections.push(("probes (see `abyss probe <id>` for the values)".to_string(), probes));
    }
    if !modules.is_empty() {
        sections.push(("loaded modules".to_string(), modules));
    }
    if out.json {
        sections.push(("output".to_string(), output));
        out.sections("", sections, "");
        return Ok(());
    }
    out.sections(&format!("run {id}"), sections, "");
    for (name, idx) in [("stdout", 0), ("stderr", 1)] {
        if let Some(text) = output.rows.first().and_then(|r| r[idx].as_str()) {
            if !text.trim().is_empty() {
                println!("\n[{name} (tail)]");
                for line in text.lines() {
                    println!("  {line}");
                }
            }
        }
    }
    Ok(())
}

/// Probe hits as a table with one column per probed expression.
pub fn probe(project: &Project, out: &Out, id: i64) -> Result<()> {
    let db = project.open_db_readonly()?;
    let head = db.query("SELECT location, exprs, hits, truncated FROM probe WHERE id = ?1", &[int(id)])?;
    let Some(row) = head.rows.first() else { bail!("no probe {id} (see `abyss runs show <run>`)") };
    let exprs: Vec<String> = serde_json::from_str(&row[1].show()).unwrap_or_default();
    let hits = views::probe_hits(id).page(&db, out.rows(50), out.offset)?;
    let mut cols = vec!["seq".to_string(), "thread".to_string()];
    cols.extend(exprs.iter().cloned());
    let rows = hits
        .rows
        .iter()
        .map(|r| {
            let vals: Vec<String> = serde_json::from_str(&r[2].show()).unwrap_or_default();
            let mut cells = vec![r[0].clone(), r[1].clone()];
            for i in 0..exprs.len() {
                cells.push(abyss_db::Cell::Text(vals.get(i).cloned().unwrap_or_default()));
            }
            cells
        })
        .collect();
    if !out.json {
        println!(
            "probe {id} at {}: {} hits{}",
            out.short(&row[0].show()),
            row[2].show(),
            if row[3].as_i64() == Some(1) { " (recording stopped at the hit limit)" } else { "" }
        );
    }
    out.table(abyss_db::Table { cols, rows, more: hits.more }, "no hits recorded");
    Ok(())
}

pub fn query(project: &Project, out: &Out, sql: &str) -> Result<()> {
    let db = project.open_db_readonly()?;
    let trimmed = sql.trim().trim_end_matches(';');
    let table = db.query_page(trimmed, &[], out.rows(40), out.offset)?;
    out.table(table, "(no rows)");
    Ok(())
}

pub fn schema(project: &Project, out: &Out) -> Result<()> {
    let db = project.open_db_readonly()?;
    let table = views::schema_summary(&db)?;
    out.table(table, "");
    if !out.json {
        println!("(query with `abyss query \"SELECT ...\"`; addresses are integers, file ids join to file.path)");
    }
    Ok(())
}
