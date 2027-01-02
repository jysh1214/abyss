//! Named queries over the report. The CLI and the TUI both call these, so they show the
//! same facts. Each query is a [`Q`] (SQL plus arguments) that the caller runs with a row
//! limit; nothing here returns an unbounded listing.

use crate::{int, text, Db, Table};
use anyhow::{anyhow, bail, Result};
use rusqlite::types::Value;

/// A query ready to run.
#[derive(Debug, Clone)]
pub struct Q {
    pub sql: String,
    pub args: Vec<Value>,
}

impl Q {
    pub fn new(sql: impl Into<String>, args: Vec<Value>) -> Q {
        Q { sql: sql.into(), args }
    }

    pub fn page(&self, db: &Db, limit: usize, offset: usize) -> Result<Table> {
        db.query_page(&self.sql, &self.args, limit, offset)
    }

    pub fn all(&self, db: &Db) -> Result<Table> {
        db.query(&self.sql, &self.args)
    }
}

/// The revision and variant a command works on.
#[derive(Debug, Clone)]
pub struct Scope {
    pub revision_id: i64,
    pub revision: String,
    pub variant_id: i64,
    pub variant: String,
    pub kind: String,
    pub target: String,
}

/// Pick the revision (latest unless named) and the variant (named, else `plain`, else the
/// most recently built one).
pub fn resolve_scope(db: &Db, revision: Option<&str>, variant: Option<&str>) -> Result<Scope> {
    let rev = match revision {
        Some(label) => db
            .query("SELECT id, label FROM revision WHERE label = ?1", &[text(label)])?
            .rows
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("no revision `{label}` in the report (see `abyss status`)"))?,
        None => db
            .query("SELECT id, label FROM revision ORDER BY id DESC LIMIT 1", &[])?
            .rows
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("the report has no builds yet; run `abyss build -- <command>`"))?,
    };
    let revision_id = rev[0].as_i64().unwrap_or(0);
    let label = rev[1].show();
    let row = match variant {
        Some(name) => db.query(
            "SELECT id, name, kind, target FROM variant WHERE revision_id = ?1 AND name = ?2",
            &[int(revision_id), text(name)],
        )?,
        None => db.query(
            "SELECT id, name, kind, target FROM variant WHERE revision_id = ?1
             ORDER BY (name = 'plain') DESC, built_at DESC, id DESC LIMIT 1",
            &[int(revision_id)],
        )?,
    };
    let Some(v) = row.rows.into_iter().next() else {
        let known = db
            .query("SELECT group_concat(name, ', ') FROM variant WHERE revision_id = ?1", &[int(revision_id)])?
            .rows
            .first()
            .map(|r| r[0].show())
            .unwrap_or_default();
        bail!(
            "revision `{label}` has no variant `{}` (built: {})",
            variant.unwrap_or("plain"),
            if known == "-" { "none".to_string() } else { known }
        );
    };
    Ok(Scope {
        revision_id,
        revision: label,
        variant_id: v[0].as_i64().unwrap_or(0),
        variant: v[1].show(),
        kind: v[2].show(),
        target: v[3].show(),
    })
}

#[derive(Debug, Clone)]
pub struct BinaryRef {
    pub id: i64,
    pub path: String,
    pub arch: String,
    pub build_id: String,
}

/// The binary a command refers to: `selector` matches a path suffix, otherwise the most
/// recently indexed executable of the variant.
pub fn resolve_binary(db: &Db, scope: &Scope, selector: Option<&str>) -> Result<BinaryRef> {
    let t = match selector {
        Some(sel) => db.query(
            "SELECT id, path, arch, build_id FROM binary
             WHERE variant_id = ?1 AND (path = ?2 OR path LIKE '%/' || ?2)
             ORDER BY indexed_at DESC, id DESC",
            &[int(scope.variant_id), text(sel)],
        )?,
        None => db.query(
            "SELECT id, path, arch, build_id FROM binary WHERE variant_id = ?1
             ORDER BY (kind = 'exe') DESC, indexed_at DESC, id DESC",
            &[int(scope.variant_id)],
        )?,
    };
    let Some(r) = t.rows.first() else {
        bail!(
            "variant `{}` has no indexed binary{} (run `abyss build` or `abyss index <elf>`)",
            scope.variant,
            selector.map(|s| format!(" matching `{s}`")).unwrap_or_default()
        );
    };
    Ok(BinaryRef { id: r[0].as_i64().unwrap_or(0), path: r[1].show(), arch: r[2].show(), build_id: r[3].show() })
}

#[derive(Debug, Clone)]
pub struct FunctionRef {
    pub id: i64,
    pub binary_id: i64,
    pub name: String,
    pub display: String,
    pub addr: u64,
    pub size: u64,
    pub file: Option<String>,
    pub line: Option<i64>,
}

fn function_from_row(r: &[crate::Cell]) -> FunctionRef {
    FunctionRef {
        id: r[0].as_i64().unwrap_or(0),
        binary_id: r[1].as_i64().unwrap_or(0),
        name: r[2].show(),
        display: r[3].show(),
        addr: r[4].as_i64().unwrap_or(0) as u64,
        size: r[5].as_i64().unwrap_or(0) as u64,
        file: r[6].as_str().map(|s| s.to_string()),
        line: r[7].as_i64(),
    }
}

const FUNCTION_COLS: &str = "f.id, f.binary_id, f.name, f.display, f.addr, f.size, fl.path, f.line";

/// Look a function up by linkage name, demangled name, or address (`0x...`, any address
/// inside the function). An ambiguous name is an error that lists the candidates.
pub fn find_function(db: &Db, binary_id: i64, spec: &str) -> Result<FunctionRef> {
    let from = "FROM function f LEFT JOIN file fl ON fl.id = f.file_id";
    if let Some(hex) = spec.strip_prefix("0x").or_else(|| spec.strip_prefix("0X")) {
        let addr = u64::from_str_radix(hex, 16).map_err(|_| anyhow!("bad address `{spec}`"))? as i64;
        let t = db.query(
            &format!(
                "SELECT {FUNCTION_COLS} {from} WHERE f.binary_id = ?1 AND f.addr <= ?2
                 AND ?2 < f.addr + max(f.size, 1) ORDER BY f.addr DESC LIMIT 1"
            ),
            &[int(binary_id), int(addr)],
        )?;
        return t.rows.first().map(|r| function_from_row(r)).ok_or_else(|| anyhow!("no function contains {spec}"));
    }
    let exact = db.query(
        &format!("SELECT {FUNCTION_COLS} {from} WHERE f.binary_id = ?1 AND (f.name = ?2 OR f.display = ?2) ORDER BY f.addr"),
        &[int(binary_id), text(spec)],
    )?;
    let t = if exact.rows.is_empty() {
        // Fall back to "name without the argument list" and to a unique substring.
        let loose = db.query(
            &format!(
                "SELECT {FUNCTION_COLS} {from} WHERE f.binary_id = ?1 AND
                 (f.display LIKE ?2 || '(%' OR f.display LIKE '%::' || ?2 OR f.display LIKE '%::' || ?2 || '(%')
                 ORDER BY f.addr"
            ),
            &[int(binary_id), text(spec)],
        )?;
        if loose.rows.is_empty() {
            db.query(
                &format!(
                    "SELECT {FUNCTION_COLS} {from} WHERE f.binary_id = ?1 AND f.display LIKE '%' || ?2 || '%' ORDER BY f.addr LIMIT 12"
                ),
                &[int(binary_id), text(spec)],
            )?
        } else {
            loose
        }
    } else {
        exact
    };
    match t.rows.len() {
        0 => bail!("no function named `{spec}` (try `abyss fn list --grep {spec}`)"),
        1 => Ok(function_from_row(&t.rows[0])),
        _ => {
            let names: Vec<String> = t
                .rows
                .iter()
                .take(8)
                .map(|r| format!("{} at {:#x}", r[3].show(), r[4].as_i64().unwrap_or(0)))
                .collect();
            bail!("`{spec}` is ambiguous; use an address: {}", names.join("; "))
        }
    }
}

/// Revisions, variants, binaries and run counts: the first thing to look at.
pub fn status(db: &Db) -> Q {
    let _ = db;
    Q::new(
        "SELECT r.label AS revision, v.name AS variant, v.target,
                (SELECT count(*) FROM binary b WHERE b.variant_id = v.id) AS binaries,
                (SELECT count(*) FROM src_function s WHERE s.variant_id = v.id) AS functions,
                (SELECT count(*) FROM finding f WHERE f.variant_id = v.id) AS findings,
                (SELECT count(*) FROM run x WHERE x.variant_id = v.id) AS runs,
                datetime(v.built_at, 'unixepoch', 'localtime') AS built,
                v.flags
         FROM variant v JOIN revision r ON r.id = v.revision_id
         ORDER BY r.id DESC, v.id",
        vec![],
    )
}

pub fn binaries(scope: &Scope) -> Q {
    Q::new(
        "SELECT b.id, b.path, b.arch, b.kind, b.is_static AS static, b.has_dwarf AS dwarf,
                b.text_size, (SELECT count(*) FROM function f WHERE f.binary_id = b.id) AS functions,
                substr(b.build_id, 1, 16) AS build_id
         FROM binary b WHERE b.variant_id = ?1 ORDER BY (b.kind = 'exe') DESC, b.path",
        vec![int(scope.variant_id)],
    )
}

/// Id of the most recent profile run of a variant, if any.
pub fn latest_profile_run(db: &Db, variant_id: i64) -> Result<Option<i64>> {
    db.scalar_i64(
        "SELECT id FROM run WHERE variant_id = ?1 AND kind IN ('perf', 'gdb-sample') AND EXISTS
             (SELECT 1 FROM sample s WHERE s.run_id = run.id) ORDER BY id DESC LIMIT 1",
        &[int(variant_id)],
    )
}

pub enum FnSort {
    Addr,
    Size,
    Name,
    Complexity,
    Frame,
    Findings,
    Hot,
}

/// One line per function of a binary, with the numbers that tell which ones to look at.
pub fn functions(db: &Db, scope: &Scope, binary_id: i64, grep: Option<&str>, sort: FnSort, user_only: bool) -> Result<Q> {
    let prof = latest_profile_run(db, scope.variant_id)?.unwrap_or(-1);
    let order = match sort {
        FnSort::Addr => "addr_raw",
        FnSort::Size => "size DESC",
        FnSort::Name => "function",
        FnSort::Complexity => "cx DESC, size DESC",
        FnSort::Frame => "frame DESC, size DESC",
        FnSort::Findings => "findings DESC, size DESC",
        FnSort::Hot => "self_pct DESC, size DESC",
    };
    let mut filter = String::new();
    let mut args = vec![int(binary_id), int(scope.revision_id), int(scope.variant_id), int(prof)];
    if let Some(g) = grep {
        filter.push_str(" AND (f.display LIKE '%' || ?5 || '%' OR f.name LIKE '%' || ?5 || '%')");
        args.push(text(g));
    }
    if user_only {
        // "User code" is what the wrapper compiled: files in which the plugin saw function
        // definitions. A binary indexed without the plugin falls back to "has a source file".
        let has_facts = db
            .scalar_i64("SELECT 1 FROM src_function WHERE variant_id = ?1 LIMIT 1", &[int(scope.variant_id)])?
            .is_some();
        if has_facts {
            filter.push_str(" AND f.file_id IN (SELECT DISTINCT file_id FROM src_function WHERE variant_id = ?3)");
        } else {
            filter.push_str(" AND f.file_id IS NOT NULL");
        }
    }
    Ok(Q::new(
        format!(
            "SELECT function, addr, size, frame, loc, cx, ir_insts, findings, missed, self_pct FROM (
               SELECT f.display AS function, printf('0x%x', f.addr) AS addr, f.addr AS addr_raw, f.size AS size,
                      f.frame_size AS frame,
                      CASE WHEN fl.path IS NULL THEN NULL ELSE fl.path || ':' || f.line END AS loc,
                      (SELECT max(s.complexity) FROM src_function s WHERE s.variant_id = ?3 AND s.name = f.name) AS cx,
                      (SELECT max(i.insts) FROM ir_function i WHERE i.variant_id = ?3 AND i.name = f.name) AS ir_insts,
                      (SELECT count(DISTINCT x.fingerprint) FROM finding x JOIN variant xv ON xv.id = x.variant_id
                        WHERE xv.revision_id = ?2 AND x.function IN (f.name, f.display)) AS findings,
                      (SELECT count(*) FROM remark m WHERE m.variant_id = ?3 AND m.function = f.name AND m.kind = 'missed') AS missed,
                      (SELECT round(100.0 * sum(sa.count) / (SELECT max(sum(count), 1) FROM sample WHERE run_id = ?4), 1)
                         FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id AND sf.idx = 0
                        WHERE sa.run_id = ?4 AND sf.function_id = f.id) AS self_pct
               FROM function f LEFT JOIN file fl ON fl.id = f.file_id
               WHERE f.binary_id = ?1{filter}
             ) ORDER BY {order}"
        ),
        args,
    ))
}

/// Everything the report knows about one function, as separate small tables.
pub struct FunctionFacts {
    pub sections: Vec<(String, Table)>,
}

pub fn function_facts(db: &Db, scope: &Scope, f: &FunctionRef, limit: usize) -> Result<FunctionFacts> {
    let mut sections = Vec::new();
    let names = [text(f.name.clone()), text(f.display.clone())];
    let mut add = |title: &str, q: Q| -> Result<()> {
        let t = q.page(db, limit, 0)?;
        if !t.is_empty() {
            sections.push((title.to_string(), t));
        }
        Ok(())
    };

    add(
        "source",
        Q::new(
            "SELECT s.signature, fl.path || ':' || s.line AS loc, s.end_line - s.line + 1 AS lines,
                    s.complexity AS cx, s.is_static AS static, s.is_inline AS inline
             FROM src_function s LEFT JOIN file fl ON fl.id = s.file_id
             WHERE s.variant_id = ?1 AND s.name = ?2 LIMIT 1",
            vec![int(scope.variant_id), names[0].clone()],
        ),
    )?;
    add(
        "machine code",
        Q::new(
            "SELECT printf('0x%x', f.addr) AS addr, f.size, f.frame_size AS frame,
                    (SELECT count(*) FROM inline_site i WHERE i.function_id = f.id) AS inlined_sites,
                    b.path AS binary
             FROM function f JOIN binary b ON b.id = f.binary_id WHERE f.id = ?1",
            vec![int(f.id)],
        ),
    )?;
    add(
        "after optimization (IR)",
        Q::new(
            "SELECT phase, insts, blocks, loops, max_loop_depth AS depth, allocas, alloca_bytes,
                    loads, stores, calls, indirect_calls AS icalls, attrs
             FROM ir_function WHERE variant_id = ?1 AND name = ?2 ORDER BY phase",
            vec![int(scope.variant_id), names[0].clone()],
        ),
    )?;
    add(
        "variables",
        Q::new(
            "SELECT kind, name, type, location, decl_line AS line FROM variable
             WHERE function_id = ?1 ORDER BY (kind = 'param') DESC, rowid",
            vec![int(f.id)],
        ),
    )?;
    add(
        "calls (as written)",
        Q::new(
            "SELECT coalesce(c.callee, '(indirect)') AS callee, c.kind, c.line,
                    CASE WHEN EXISTS (SELECT 1 FROM inlined_call i WHERE i.variant_id = c.variant_id
                                      AND i.caller = c.caller AND i.callee = c.callee AND i.line = c.line)
                         THEN 'inlined' ELSE '' END AS fate
             FROM call_edge c WHERE c.variant_id = ?1 AND c.source = 'ast' AND c.caller = ?2
             ORDER BY c.line",
            vec![int(scope.variant_id), names[0].clone()],
        ),
    )?;
    add(
        "callers (as written)",
        Q::new(
            "SELECT c.caller, c.kind, fl.path || ':' || c.line AS loc
             FROM call_edge c LEFT JOIN file fl ON fl.id = c.file_id
             WHERE c.variant_id = ?1 AND c.source = 'ast' AND c.callee = ?2 ORDER BY c.caller, c.line",
            vec![int(scope.variant_id), names[0].clone()],
        ),
    )?;
    add(
        "inlined into this function",
        Q::new(
            "SELECT DISTINCT phase, callee, fl.path || ':' || i.line AS call_site
             FROM inlined_call i LEFT JOIN file fl ON fl.id = i.file_id
             WHERE i.variant_id = ?1 AND i.caller = ?2 ORDER BY phase, i.line",
            vec![int(scope.variant_id), names[0].clone()],
        ),
    )?;
    add(
        "this function was inlined into",
        Q::new(
            "SELECT DISTINCT phase, caller, fl.path || ':' || i.line AS call_site
             FROM inlined_call i LEFT JOIN file fl ON fl.id = i.file_id
             WHERE i.variant_id = ?1 AND i.callee IN (?2, ?3) ORDER BY phase, caller",
            vec![int(scope.variant_id), names[0].clone(), names[1].clone()],
        ),
    )?;
    add(
        "loops",
        Q::new(
            "SELECT phase, fl.path || ':' || l.line AS loc, depth, blocks, inlined
             FROM src_loop l LEFT JOIN file fl ON fl.id = l.file_id
             WHERE l.variant_id = ?1 AND l.function = ?2 ORDER BY phase, l.line",
            vec![int(scope.variant_id), names[0].clone()],
        ),
    )?;
    add(
        "optimization remarks",
        Q::new(
            "SELECT kind, pass, name, line, message FROM remark
             WHERE variant_id = ?1 AND function = ?2
             ORDER BY (kind = 'missed') DESC, line",
            vec![int(scope.variant_id), names[0].clone()],
        ),
    )?;
    if db.has_coverage() {
        // What the runs of the revision's coverage builds say about this function,
        // whichever variant is being looked at. A function local to its file is named
        // `file.c:name` there.
        add(
            "coverage",
            Q::new(
                "SELECT c.variant, c.runs, c.calls,
                        (SELECT count(DISTINCT l.line) FROM cov_line l JOIN run r ON r.id = l.run_id
                          WHERE r.variant_id = c.vid AND l.file_id = c.file_id AND l.line BETWEEN c.line AND c.end_line) AS lines,
                        (SELECT count(*) FROM (SELECT l.line FROM cov_line l JOIN run r ON r.id = l.run_id
                          WHERE r.variant_id = c.vid AND l.file_id = c.file_id AND l.line BETWEEN c.line AND c.end_line
                          GROUP BY l.line HAVING sum(l.count) = 0)) AS never_ran
                 FROM (SELECT v.id AS vid, v.name AS variant, cf.file_id, cf.line, max(cf.end_line) AS end_line,
                              count(DISTINCT cf.run_id) AS runs, sum(cf.count) AS calls
                       FROM cov_function cf JOIN run r ON r.id = cf.run_id JOIN variant v ON v.id = r.variant_id
                       WHERE v.revision_id = ?1 AND (cf.name = ?2 OR cf.name LIKE '%:' || ?2)
                       GROUP BY v.id, cf.file_id, cf.line) c ORDER BY c.vid",
                vec![int(scope.revision_id), names[0].clone()],
            ),
        )?;
    }
    add(
        "findings (all variants)",
        Q::new(
            "SELECT x.id, x.facet, x.rule, v.name AS variant, fl.path || ':' || x.line AS loc, x.message
             FROM finding x LEFT JOIN variant v ON v.id = x.variant_id LEFT JOIN file fl ON fl.id = x.file_id
             WHERE (v.revision_id = ?1 OR v.id IS NULL) AND x.function IN (?2, ?3)
             ORDER BY x.facet, x.line",
            vec![int(scope.revision_id), names[0].clone(), names[1].clone()],
        ),
    )?;
    if let Some(run) = latest_profile_run(db, scope.variant_id)? {
        add(
            "profile (latest run)",
            Q::new(
                "SELECT ?2 AS run,
                        (SELECT coalesce(sum(sa.count), 0) FROM sample sa JOIN stack_frame sf
                           ON sf.stack_id = sa.stack_id AND sf.idx = 0
                          WHERE sa.run_id = ?2 AND sf.function_id = ?1) AS self_samples,
                        (SELECT coalesce(sum(sa.count), 0) FROM sample sa
                          WHERE sa.run_id = ?2 AND EXISTS (SELECT 1 FROM stack_frame sf
                                WHERE sf.stack_id = sa.stack_id AND sf.function_id = ?1)) AS total_samples,
                        (SELECT sum(count) FROM sample WHERE run_id = ?2) AS run_samples",
                vec![int(f.id), int(run)],
            ),
        )?;
    }
    Ok(FunctionFacts { sections })
}

/// Findings of a revision across every variant (facets live in different variants).
/// The same defect reported by several variants or runs is one row; `id` is its first
/// report and `seen` says how often it was reported.
pub fn findings(scope: &Scope, facet: Option<&str>, function: Option<&str>, file: Option<&str>, run: Option<i64>) -> Q {
    let mut sql = String::from(
        "SELECT min(x.id) AS id, x.facet, x.rule, x.severity AS sev,
                group_concat(DISTINCT v.name) AS variants, count(*) AS seen,
                x.function, fl.path || ':' || x.line AS loc, x.message
         FROM finding x LEFT JOIN variant v ON v.id = x.variant_id LEFT JOIN file fl ON fl.id = x.file_id
         WHERE (v.revision_id = ?1 OR x.variant_id IS NULL)",
    );
    let mut args = vec![int(scope.revision_id)];
    if let Some(f) = facet {
        args.push(text(f));
        sql.push_str(&format!(" AND x.facet = ?{}", args.len()));
    }
    if let Some(f) = function {
        args.push(text(f));
        sql.push_str(&format!(" AND x.function = ?{}", args.len()));
    }
    if let Some(f) = file {
        args.push(text(f));
        sql.push_str(&format!(" AND fl.path LIKE '%' || ?{}", args.len()));
    }
    if let Some(r) = run {
        args.push(int(r));
        sql.push_str(&format!(" AND x.run_id = ?{}", args.len()));
    }
    sql.push_str(" GROUP BY x.fingerprint ORDER BY (x.severity = 'error') DESC, x.facet, fl.path, x.line, id");
    Q::new(sql, args)
}

pub fn finding_header(id: i64) -> Q {
    Q::new(
        "SELECT x.id, x.facet, x.rule, x.severity, v.name AS variant, x.run_id AS run, x.function,
                fl.path || ':' || x.line || CASE WHEN x.col IS NULL THEN '' ELSE ':' || x.col END AS loc,
                x.message, x.detail
         FROM finding x LEFT JOIN variant v ON v.id = x.variant_id LEFT JOIN file fl ON fl.id = x.file_id
         WHERE x.id = ?1",
        vec![int(id)],
    )
}

pub fn finding_frames(id: i64) -> Q {
    Q::new(
        "SELECT fr.stack, fr.idx AS '#', fr.function,
                CASE WHEN fl.path IS NULL THEN fr.module ELSE fl.path || ':' || fr.line END AS loc,
                CASE WHEN fr.addr IS NULL THEN NULL ELSE printf('0x%x', fr.addr) END AS addr, fr.note
         FROM finding_frame fr LEFT JOIN file fl ON fl.id = fr.file_id
         WHERE fr.finding_id = ?1 ORDER BY fr.rowid",
        vec![int(id)],
    )
}

pub fn remarks(scope: &Scope, function: Option<&str>, kind: Option<&str>, pass: Option<&str>) -> Q {
    let mut sql = String::from(
        "SELECT m.kind, m.pass, m.name, m.function, fl.path || ':' || m.line AS loc, m.message
         FROM remark m LEFT JOIN file fl ON fl.id = m.file_id WHERE m.variant_id = ?1",
    );
    let mut args = vec![int(scope.variant_id)];
    for (col, val) in [("m.function", function), ("m.kind", kind), ("m.pass", pass)] {
        if let Some(v) = val {
            args.push(text(v));
            sql.push_str(&format!(" AND {col} = ?{}", args.len()));
        }
    }
    sql.push_str(" ORDER BY (m.kind = 'missed') DESC, fl.path, m.line, m.pass");
    Q::new(sql, args)
}

pub fn records(scope: &Scope, grep: Option<&str>) -> Q {
    let mut sql = String::from(
        "SELECT r.name, r.kind, r.size, r.align, r.padding AS pad,
                (SELECT count(*) FROM record_field f WHERE f.record_id = r.id) AS fields,
                fl.path || ':' || r.line AS loc
         FROM record r LEFT JOIN file fl ON fl.id = r.file_id WHERE r.variant_id = ?1",
    );
    let mut args = vec![int(scope.variant_id)];
    if let Some(g) = grep {
        args.push(text(g));
        sql.push_str(" AND r.name LIKE '%' || ?2 || '%'");
    }
    sql.push_str(" GROUP BY r.name, r.size ORDER BY coalesce(r.padding, 0) DESC, r.size DESC, r.name");
    Q::new(sql, args)
}

pub fn record_fields(scope: &Scope, name: &str) -> Q {
    Q::new(
        "SELECT f.offset_bits / 8 AS offset, f.size_bits / 8 AS size, f.name, f.type,
                CASE WHEN f.size_bits % 8 != 0 OR f.offset_bits % 8 != 0
                     THEN 'bit ' || f.offset_bits || '+' || f.size_bits ELSE '' END AS bits
         FROM record_field f WHERE f.record_id =
              (SELECT id FROM record WHERE variant_id = ?1 AND name = ?2 ORDER BY id LIMIT 1)
         ORDER BY f.idx",
        vec![int(scope.variant_id), text(name)],
    )
}

pub fn globals(scope: &Scope, grep: Option<&str>) -> Q {
    let mut sql = String::from(
        "SELECT g.display AS name, g.type, g.size, g.is_static AS static, g.is_const AS const,
                fl.path || ':' || g.line AS loc
         FROM global_var g LEFT JOIN file fl ON fl.id = g.file_id WHERE g.variant_id = ?1",
    );
    let mut args = vec![int(scope.variant_id)];
    if let Some(g) = grep {
        args.push(text(g));
        sql.push_str(" AND g.display LIKE '%' || ?2 || '%'");
    }
    sql.push_str(" ORDER BY g.size DESC, g.display");
    Q::new(sql, args)
}

/// Call edges in or out of a function. `source`: ast, ir-compile or ir-lto.
pub fn calls(scope: &Scope, function: &str, source: &str, callers: bool) -> Q {
    let (me, other) = if callers { ("c.callee", "c.caller") } else { ("c.caller", "coalesce(c.callee, '(indirect)')") };
    Q::new(
        format!(
            "SELECT {other} AS function, c.kind, count(*) AS sites, min(fl.path || ':' || c.line) AS first_site
             FROM call_edge c LEFT JOIN file fl ON fl.id = c.file_id
             WHERE c.variant_id = ?1 AND c.source = ?2 AND {me} = ?3
             GROUP BY 1, 2 ORDER BY sites DESC, 1"
        ),
        vec![int(scope.variant_id), text(source), text(function)],
    )
}

/// What the report knows about one source line, across facets and variants.
pub fn source_line_sections(db: &Db, scope: &Scope, file_suffix: &str, line: i64, limit: usize) -> Result<Vec<(String, Table)>> {
    let mut out = Vec::new();
    let file_ids = db.query(
        "SELECT id, path FROM file WHERE path = ?1 OR path LIKE '%/' || ?1 ORDER BY length(path)",
        &[text(file_suffix)],
    )?;
    if file_ids.rows.is_empty() {
        bail!("no indexed source file matches `{file_suffix}`");
    }
    if file_ids.rows.len() > 1 {
        let names: Vec<String> = file_ids.rows.iter().take(6).map(|r| r[1].show()).collect();
        bail!("`{file_suffix}` matches several files; be more specific: {}", names.join(", "));
    }
    let fid = file_ids.rows[0][0].clone();
    let fid = int(fid.as_i64().unwrap_or(0));
    let mut add = |title: &str, q: Q| -> Result<()> {
        let t = q.page(db, limit, 0)?;
        if !t.is_empty() {
            out.push((title.to_string(), t));
        }
        Ok(())
    };
    add(
        "function",
        Q::new(
            "SELECT s.display AS function, s.signature, s.line || '-' || s.end_line AS lines, s.complexity AS cx
             FROM src_function s WHERE s.variant_id = ?1 AND s.file_id = ?2 AND s.line <= ?3 AND s.end_line >= ?3",
            vec![int(scope.variant_id), fid.clone(), int(line)],
        ),
    )?;
    add(
        "machine code for this line",
        Q::new(
            "SELECT variant, in_function, count(*) AS ranges, sum(bytes) AS bytes, printf('0x%x', min(addr)) AS first_addr
             FROM (SELECT v.id AS vid, v.name AS variant, l.addr AS addr, l.end_addr - l.addr AS bytes,
                          (SELECT f.display FROM function f WHERE f.binary_id = l.binary_id AND f.addr <= l.addr
                            ORDER BY f.addr DESC LIMIT 1) AS in_function
                   FROM line l JOIN binary b ON b.id = l.binary_id JOIN variant v ON v.id = b.variant_id
                   WHERE l.file_id = ?1 AND l.line = ?2 AND v.revision_id = ?3)
             GROUP BY vid, in_function ORDER BY vid, min(addr)",
            vec![fid.clone(), int(line), int(scope.revision_id)],
        ),
    )?;
    add(
        "findings",
        Q::new(
            "SELECT x.id, x.facet, x.rule, v.name AS variant, x.run_id AS run, x.message
             FROM finding x LEFT JOIN variant v ON v.id = x.variant_id
             WHERE x.file_id = ?1 AND x.line = ?2 AND (v.revision_id = ?3 OR v.id IS NULL) ORDER BY x.facet",
            vec![fid.clone(), int(line), int(scope.revision_id)],
        ),
    )?;
    if db.has_coverage() {
        add(
            "coverage",
            Q::new(
                "SELECT v.name AS variant, count(DISTINCT c.run_id) AS runs, sum(c.count) AS times_run,
                        (SELECT count(*) FROM (SELECT b.side FROM cov_branch b JOIN run r2 ON r2.id = b.run_id
                          WHERE r2.variant_id = v.id AND b.file_id = c.file_id AND b.line = c.line
                          GROUP BY b.side HAVING sum(b.count) = 0)) AS branch_outcomes_never_taken
                 FROM cov_line c JOIN run r ON r.id = c.run_id JOIN variant v ON v.id = r.variant_id
                 WHERE c.file_id = ?1 AND c.line = ?2 AND v.revision_id = ?3 GROUP BY v.id ORDER BY v.id",
                vec![fid.clone(), int(line), int(scope.revision_id)],
            ),
        )?;
    }
    add(
        "findings with this line on a stack",
        Q::new(
            "SELECT DISTINCT x.id, x.facet, x.rule, fr.stack, fr.idx AS frame, x.message
             FROM finding_frame fr JOIN finding x ON x.id = fr.finding_id LEFT JOIN variant v ON v.id = x.variant_id
             WHERE fr.file_id = ?1 AND fr.line = ?2 AND (v.revision_id = ?3 OR v.id IS NULL)
               AND NOT (x.file_id IS ?1 AND x.line IS ?2) ORDER BY x.id",
            vec![fid.clone(), int(line), int(scope.revision_id)],
        ),
    )?;
    add(
        "optimization remarks",
        Q::new(
            "SELECT v.name AS variant, m.kind, m.pass, m.name, m.function, m.message
             FROM remark m JOIN variant v ON v.id = m.variant_id
             WHERE m.file_id = ?1 AND m.line = ?2 AND v.revision_id = ?3 ORDER BY (m.kind = 'missed') DESC",
            vec![fid.clone(), int(line), int(scope.revision_id)],
        ),
    )?;
    add(
        "loops starting here",
        Q::new(
            "SELECT v.name AS variant, l.phase, l.function, l.depth, count(*) AS copies, max(l.inlined) AS inlined
             FROM src_loop l JOIN variant v ON v.id = l.variant_id
             WHERE l.file_id = ?1 AND l.line = ?2 AND v.revision_id = ?3
             GROUP BY v.id, l.phase, l.function, l.depth ORDER BY v.id, l.phase",
            vec![fid.clone(), int(line), int(scope.revision_id)],
        ),
    )?;
    add(
        "calls on this line",
        Q::new(
            "SELECT c.caller, coalesce(c.callee, '(indirect)') AS callee, c.kind,
                    CASE WHEN EXISTS (SELECT 1 FROM inlined_call i WHERE i.variant_id = c.variant_id
                         AND i.caller = c.caller AND i.callee = c.callee AND i.line = c.line)
                         THEN 'inlined' ELSE '' END AS fate
             FROM call_edge c WHERE c.variant_id = ?1 AND c.source = 'ast' AND c.file_id = ?2 AND c.line = ?3",
            vec![int(scope.variant_id), fid.clone(), int(line)],
        ),
    )?;
    if let Some(run) = latest_profile_run(db, scope.variant_id)? {
        add(
            "profile (latest run, samples whose leaf is on this line)",
            Q::new(
                "SELECT ?4 AS run, sum(sa.count) AS samples,
                        round(100.0 * sum(sa.count) / (SELECT sum(count) FROM sample WHERE run_id = ?4), 2) AS pct
                 FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id AND sf.idx = 0
                 JOIN line l ON l.binary_id = sf.binary_id AND l.addr <= sf.addr AND sf.addr < l.end_addr
                 WHERE sa.run_id = ?4 AND l.file_id = ?1 AND l.line = ?2 AND ?3 = ?3
                 HAVING sum(sa.count) > 0",
                vec![fid.clone(), int(line), int(scope.revision_id), int(run)],
            ),
        )?;
    }
    Ok(out)
}

/// Line-table rows that cover a function: `addr, end_addr, path, line`, by address.
pub fn function_lines(binary_id: i64, addr: u64, size: u64) -> Q {
    Q::new(
        "SELECT l.addr, l.end_addr, fl.path, l.line FROM line l JOIN file fl ON fl.id = l.file_id
         WHERE l.binary_id = ?1 AND l.addr >= ?2 AND l.addr < ?3 ORDER BY l.addr",
        vec![int(binary_id), int(addr as i64), int(addr.saturating_add(size.max(1)) as i64)],
    )
}

/// Inlined-code ranges inside a function: `low, high, callee, depth`.
pub fn function_inline_sites(function_id: i64) -> Q {
    Q::new(
        "SELECT low, high, callee, depth FROM inline_site WHERE function_id = ?1 ORDER BY low, depth",
        vec![int(function_id)],
    )
}

/// The captured output tails of a run: `stdout_tail, stderr_tail`.
pub fn run_output(run_id: i64) -> Q {
    Q::new("SELECT stdout_tail, stderr_tail FROM run WHERE id = ?1", vec![int(run_id)])
}

/// Static description of an address in a binary.
pub fn address_sections(db: &Db, binary_id: i64, addr: u64, limit: usize) -> Result<Vec<(String, Table)>> {
    let mut out = Vec::new();
    let a = int(addr as i64);
    let mut add = |title: &str, q: Q| -> Result<()> {
        let t = q.page(db, limit, 0)?;
        if !t.is_empty() {
            out.push((title.to_string(), t));
        }
        Ok(())
    };
    add(
        "function",
        Q::new(
            "SELECT f.display AS function, printf('0x%x', f.addr) AS start, ?2 - f.addr AS offset, f.size,
                    fl.path || ':' || f.line AS defined_at
             FROM function f LEFT JOIN file fl ON fl.id = f.file_id
             WHERE f.binary_id = ?1 AND f.addr <= ?2 AND ?2 < f.addr + max(f.size, 1)
             ORDER BY f.addr DESC LIMIT 1",
            vec![int(binary_id), a.clone()],
        ),
    )?;
    add(
        "source line",
        Q::new(
            "SELECT fl.path || ':' || l.line || CASE WHEN l.col > 0 THEN ':' || l.col ELSE '' END AS loc,
                    printf('0x%x', l.addr) AS range_start, l.end_addr - l.addr AS bytes
             FROM line l JOIN file fl ON fl.id = l.file_id
             WHERE l.binary_id = ?1 AND l.addr <= ?2 AND ?2 < l.end_addr ORDER BY l.addr DESC LIMIT 1",
            vec![int(binary_id), a.clone()],
        ),
    )?;
    add(
        "inlined from (outermost first)",
        Q::new(
            "SELECT i.depth, i.callee, fl.path || ':' || i.call_line AS called_at
             FROM inline_site i LEFT JOIN file fl ON fl.id = i.call_file_id
             WHERE i.binary_id = ?1 AND i.low <= ?2 AND ?2 < i.high ORDER BY i.depth",
            vec![int(binary_id), a.clone()],
        ),
    )?;
    Ok(out)
}

pub fn runs(scope: &Scope, all_variants: bool) -> Q {
    let filter = if all_variants { "v.revision_id = ?1" } else { "x.variant_id = ?1" };
    let arg = if all_variants { scope.revision_id } else { scope.variant_id };
    Q::new(
        format!(
            "SELECT x.id, v.name AS variant, x.kind, x.status, x.exit_code AS exit, x.signal,
                    x.duration_ms AS ms,
                    (SELECT count(*) FROM finding f WHERE f.run_id = x.id) AS findings,
                    (SELECT coalesce(sum(hits), 0) FROM probe p WHERE p.run_id = x.id) AS probe_hits,
                    (SELECT coalesce(sum(count), 0) FROM sample s WHERE s.run_id = x.id) AS samples,
                    x.argv
             FROM run x LEFT JOIN variant v ON v.id = x.variant_id WHERE {filter} ORDER BY x.id DESC"
        ),
        vec![int(arg)],
    )
}

pub fn run_header(id: i64) -> Q {
    Q::new(
        "SELECT x.id, v.name AS variant, x.kind, x.status, x.exit_code AS exit, x.signal, x.duration_ms AS ms,
                datetime(x.started_at, 'unixepoch', 'localtime') AS started, x.argv, x.cwd, x.note
         FROM run x LEFT JOIN variant v ON v.id = x.variant_id WHERE x.id = ?1",
        vec![int(id)],
    )
}

pub fn run_modules(id: i64) -> Q {
    Q::new(
        "SELECT m.path, printf('0x%x', m.base) AS base, substr(b.build_id, 1, 16) AS build_id,
                (SELECT count(*) FROM function f WHERE f.binary_id = b.id) AS functions
         FROM run_module m LEFT JOIN binary b ON b.id = m.binary_id WHERE m.run_id = ?1 ORDER BY m.base",
        vec![int(id)],
    )
}

pub fn probes(run_id: i64) -> Q {
    Q::new(
        "SELECT p.id, p.location, p.exprs, p.hits, p.truncated FROM probe p WHERE p.run_id = ?1 ORDER BY p.id",
        vec![int(run_id)],
    )
}

pub fn probe_hits(probe_id: i64) -> Q {
    Q::new("SELECT h.seq, h.thread, h.vals FROM probe_hit h WHERE h.probe_id = ?1 ORDER BY h.seq", vec![int(probe_id)])
}

/// Functions by self time for one profile run.
pub fn prof_top(run_id: i64) -> Q {
    Q::new(
        "WITH total AS (SELECT max(sum(count), 1) AS n FROM sample WHERE run_id = ?1),
              self AS (SELECT sf.name, sf.function_id, sum(sa.count) AS n
                         FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id AND sf.idx = 0
                        WHERE sa.run_id = ?1 GROUP BY sf.name),
              incl AS (SELECT name, sum(n) AS n FROM (
                         SELECT DISTINCT sa.stack_id, sa.tid, sf.name AS name, sa.count AS n
                           FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id
                          WHERE sa.run_id = ?1) GROUP BY name)
         SELECT round(100.0 * coalesce(self.n, 0) / total.n, 2) AS self_pct,
                round(100.0 * incl.n / total.n, 2) AS total_pct,
                coalesce(self.n, 0) AS self, incl.n AS total, incl.name AS function
         FROM incl LEFT JOIN self ON self.name = incl.name, total
         ORDER BY self DESC, total DESC",
        vec![int(run_id)],
    )
}

/// Self time by the function the code was written in: samples in inlined code are
/// credited to the inlined function, with the function it was inlined into as context.
pub fn prof_top_inlined(run_id: i64) -> Q {
    Q::new(
        "WITH leaf AS (
            SELECT sa.count AS n, sf.name AS host,
                   (SELECT i.callee FROM inline_site i
                     WHERE i.function_id = sf.function_id AND i.low <= sf.addr AND sf.addr < i.high
                     ORDER BY i.depth DESC LIMIT 1) AS inlined
            FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id AND sf.idx = 0
            WHERE sa.run_id = ?1)
         SELECT round(100.0 * sum(n) / (SELECT max(sum(count), 1) FROM sample WHERE run_id = ?1), 2) AS self_pct,
                sum(n) AS self, coalesce(inlined, host) AS function,
                CASE WHEN inlined IS NULL THEN '' ELSE 'inlined into ' || host END AS where_it_runs
         FROM leaf GROUP BY coalesce(inlined, host), host ORDER BY self DESC",
        vec![int(run_id)],
    )
}

/// Who calls `function` (or what it calls) in the sampled stacks of a run.
pub fn prof_neighbours(run_id: i64, function: &str, callers: bool) -> Q {
    let delta = if callers { "+ 1" } else { "- 1" };
    Q::new(
        format!(
            "SELECT round(100.0 * sum(sa.count) / (SELECT max(sum(count), 1) FROM sample WHERE run_id = ?1), 2) AS pct,
                    sum(sa.count) AS samples, other.name AS function
             FROM sample sa JOIN stack_frame me ON me.stack_id = sa.stack_id AND me.name = ?2
             JOIN stack_frame other ON other.stack_id = sa.stack_id AND other.idx = me.idx {delta}
             WHERE sa.run_id = ?1 GROUP BY other.name ORDER BY samples DESC"
        ),
        vec![int(run_id), text(function)],
    )
}

/// Self samples of one function, per source line.
pub fn prof_lines(run_id: i64, function_id: i64) -> Q {
    Q::new(
        "SELECT l.line, sum(sa.count) AS samples,
                round(100.0 * sum(sa.count) / (SELECT max(sum(count), 1) FROM sample WHERE run_id = ?1), 2) AS pct,
                fl.path AS file
         FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id AND sf.idx = 0
         LEFT JOIN line l ON l.binary_id = sf.binary_id AND l.addr <= sf.addr AND sf.addr < l.end_addr
         LEFT JOIN file fl ON fl.id = l.file_id
         WHERE sa.run_id = ?1 AND sf.function_id = ?2 GROUP BY l.file_id, l.line ORDER BY samples DESC",
        vec![int(run_id), int(function_id)],
    )
}

/// Self samples per address inside one function (for annotated disassembly).
pub fn prof_addrs(run_id: i64, function_id: i64) -> Q {
    Q::new(
        "SELECT sf.addr, sum(sa.count) AS samples
         FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id AND sf.idx = 0
         WHERE sa.run_id = ?1 AND sf.function_id = ?2 GROUP BY sf.addr ORDER BY sf.addr",
        vec![int(run_id), int(function_id)],
    )
}

/// Self-time difference between two profile runs, by function name.
pub fn prof_diff(run_a: i64, run_b: i64) -> Q {
    Q::new(
        "WITH a AS (SELECT sf.name, 100.0 * sum(sa.count) / (SELECT max(sum(count), 1) FROM sample WHERE run_id = ?1) AS pct,
                           sum(sa.count) AS n
                      FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id AND sf.idx = 0
                     WHERE sa.run_id = ?1 GROUP BY sf.name),
              b AS (SELECT sf.name, 100.0 * sum(sa.count) / (SELECT max(sum(count), 1) FROM sample WHERE run_id = ?2) AS pct,
                           sum(sa.count) AS n
                      FROM sample sa JOIN stack_frame sf ON sf.stack_id = sa.stack_id AND sf.idx = 0
                     WHERE sa.run_id = ?2 GROUP BY sf.name),
              names AS (SELECT name FROM a UNION SELECT name FROM b)
         SELECT round(coalesce(b.pct, 0) - coalesce(a.pct, 0), 2) AS delta_pct,
                round(coalesce(a.pct, 0), 2) AS a_pct, round(coalesce(b.pct, 0), 2) AS b_pct,
                coalesce(a.n, 0) AS a_samples, coalesce(b.n, 0) AS b_samples, names.name AS function
         FROM names LEFT JOIN a ON a.name = names.name LEFT JOIN b ON b.name = names.name
         ORDER BY abs(coalesce(b.pct, 0) - coalesce(a.pct, 0)) DESC",
        vec![int(run_a), int(run_b)],
    )
}

/// Table names with their columns, for agents writing their own SQL.
pub fn schema_summary(db: &Db) -> Result<Table> {
    let tables = db.query("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name", &[])?;
    let mut rows = Vec::new();
    for t in &tables.rows {
        let name = t[0].show();
        let cols = db.query(&format!("SELECT group_concat(name, ', ') FROM pragma_table_info('{name}')"), &[])?;
        let count = db.scalar_i64(&format!("SELECT count(*) FROM \"{name}\""), &[])?.unwrap_or(0);
        rows.push(vec![
            crate::Cell::Text(name),
            crate::Cell::Int(count),
            cols.rows.first().map(|r| r[0].clone()).unwrap_or(crate::Cell::Null),
        ]);
    }
    Ok(Table { cols: vec!["table".into(), "rows".into(), "columns".into()], rows, more: 0 })
}
