//! abyss-index: turns build outputs into report rows.
//!
//! * [`index_binary`]: an ELF file (symbols, DWARF, stack sizes) -> address-keyed tables.
//! * [`ingest_variant_facts`]: a variant's fragment directory (compiler plugin output,
//!   static analyzer SARIF, optimization remarks) -> name- and location-keyed tables.

mod remarks;

use abyss_db::rusqlite::params;
use abyss_db::{now, Db, NewFinding, NewFrame};
use abyss_elf::{arch_name, demangle, normalize_path, var_location_text, Image};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct BinaryStats {
    pub binary_id: i64,
    pub build_id: String,
    pub arch: String,
    pub functions: usize,
    pub with_debug: usize,
    pub lines: usize,
    pub inline_sites: usize,
    /// The file has the build id it had when it was last indexed; nothing was rewritten.
    pub unchanged: bool,
}

/// Index one ELF file into the report, replacing any earlier index of the same path in
/// the same variant. `variant_id = None` marks a system library shared by all variants;
/// those are indexed once per build id and only from their symbol table.
pub fn index_binary(db: &Db, variant_id: Option<i64>, path: &Path) -> Result<BinaryStats> {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let image = Image::load(&path)?;
    let path_text = path.to_string_lossy().to_string();
    // A binary of the project that is not inside the report directory gets a copy there,
    // so the report can be read (disassembly, pseudo-C) where that file is not.
    if variant_id.is_some() {
        abyss_db::relocate::keep_binary(db, &path, &image.build_id);
    }

    if variant_id.is_none() {
        if let Some(id) = db.scalar_i64(
            "SELECT id FROM binary WHERE variant_id IS NULL AND build_id = ?1",
            &[abyss_db::text(image.build_id.clone())],
        )? {
            return Ok(BinaryStats {
                binary_id: id,
                build_id: image.build_id.clone(),
                arch: arch_name(image.arch).into(),
                ..Default::default()
            });
        }
    }

    // An unchanged binary keeps its rows: runs, probes and profile samples point at its
    // functions by id, and rebuilding the index would cut those links for nothing.
    if let Some(v) = variant_id {
        let same = db.query(
            "SELECT id FROM binary WHERE variant_id = ?1 AND path = ?2 AND build_id = ?3",
            &[abyss_db::int(v), abyss_db::text(path_text.clone()), abyss_db::text(image.build_id.clone())],
        )?;
        if let Some(id) = same.rows.first().and_then(|r| r[0].as_i64()) {
            let count = |sql: &str| db.scalar_i64(sql, &[abyss_db::int(id)]).map(|n| n.unwrap_or(0) as usize);
            return Ok(BinaryStats {
                binary_id: id,
                build_id: image.build_id.clone(),
                arch: arch_name(image.arch).into(),
                functions: count("SELECT count(*) FROM function WHERE binary_id = ?1")?,
                with_debug: count("SELECT count(*) FROM function WHERE binary_id = ?1 AND file_id IS NOT NULL")?,
                lines: count("SELECT count(*) FROM line WHERE binary_id = ?1")?,
                inline_sites: count("SELECT count(*) FROM inline_site WHERE binary_id = ?1")?,
                unchanged: true,
            });
        }
    }

    // DWARF of system libraries is rarely present and never needed for the user's code.
    let debug = if image.has_dwarf && variant_id.is_some() {
        Some(image.debug().with_context(|| format!("reading debug info of {path_text}"))?)
    } else {
        None
    };
    let stack_sizes = image.stack_sizes();

    let tx = db.conn.unchecked_transaction()?;
    match variant_id {
        Some(v) => tx.execute("DELETE FROM binary WHERE variant_id = ?1 AND path = ?2", params![v, path_text])?,
        None => 0,
    };
    tx.execute(
        "INSERT INTO binary(variant_id, build_id, path, arch, kind, is_static, is_pie, has_dwarf, text_size, indexed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            variant_id,
            image.build_id,
            path_text,
            arch_name(image.arch),
            if image.is_exe { "exe" } else { "dso" },
            image.is_static,
            image.is_pie,
            image.has_dwarf,
            image.text_size() as i64,
            now()
        ],
    )?;
    let binary_id = tx.last_insert_rowid();
    let mut stats = BinaryStats {
        binary_id,
        build_id: image.build_id.clone(),
        arch: arch_name(image.arch).into(),
        ..Default::default()
    };

    // Functions: the symbol table is the list of what exists; DWARF adds where it came
    // from. A stripped binary with debug info still gets its functions from DWARF.
    struct Row {
        name: String,
        display: String,
        addr: u64,
        size: u64,
        file: Option<String>,
        line: Option<u32>,
        is_local: bool,
        debug_index: Option<usize>,
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    for sym in &image.functions {
        let dw = debug.as_ref().and_then(|d| {
            let i = d.functions.partition_point(|f| f.low <= sym.addr).checked_sub(1)?;
            (d.functions[i].low == sym.addr).then_some(i)
        });
        let (file, line) = match (dw, &debug) {
            (Some(i), Some(d)) => (d.functions[i].file.clone(), d.functions[i].line),
            _ => (None, None),
        };
        seen.insert(sym.addr);
        rows.push(Row {
            display: demangle(&sym.name),
            name: sym.name.clone(),
            addr: sym.addr,
            size: sym.size,
            file,
            line,
            is_local: sym.is_local,
            debug_index: dw,
        });
    }
    if let Some(d) = &debug {
        for (i, f) in d.functions.iter().enumerate() {
            if seen.insert(f.low) {
                let name = f.linkage.clone().unwrap_or_else(|| f.info.name.clone());
                rows.push(Row {
                    display: demangle(&name),
                    name,
                    addr: f.low,
                    size: f.high - f.low,
                    file: f.file.clone(),
                    line: f.line,
                    is_local: false,
                    debug_index: Some(i),
                });
            }
        }
    }
    rows.sort_by_key(|r| r.addr);

    {
        let mut insert_fn = tx.prepare(
            "INSERT INTO function(binary_id, name, display, addr, size, file_id, line, frame_size, is_local)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )?;
        let mut insert_var = tx.prepare(
            "INSERT INTO variable(function_id, name, type, kind, location, decl_line) VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
        )?;
        let mut insert_inline = tx.prepare(
            "INSERT INTO inline_site(binary_id, function_id, callee, low, high, call_file_id, call_line, depth)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for row in &rows {
            let file_id = db.opt_file_id(row.file.as_deref())?;
            insert_fn.execute(params![
                binary_id,
                row.name,
                row.display,
                row.addr as i64,
                row.size as i64,
                file_id,
                row.line,
                stack_sizes.get(&row.addr).map(|s| *s as i64),
                row.is_local
            ])?;
            stats.functions += 1;
            let (Some(i), Some(d)) = (row.debug_index, &debug) else { continue };
            stats.with_debug += 1;
            let function_id = tx.last_insert_rowid();
            let f = &d.functions[i];
            for (kind, vars) in [("param", &f.info.params), ("local", &f.info.locals)] {
                for var in vars.iter() {
                    let ty = var.ty.map(|t| d.types.name_of(t)).unwrap_or_else(|| "?".to_string());
                    insert_var.execute(params![function_id, var.name, ty, kind, var_location_text(image.arch, var)])?;
                }
            }
            for site in &f.inlines {
                let call_file = db.opt_file_id(site.call_file.as_deref())?;
                insert_inline.execute(params![
                    binary_id,
                    function_id,
                    site.callee,
                    site.low as i64,
                    site.high as i64,
                    call_file,
                    site.call_line,
                    site.depth
                ])?;
                stats.inline_sites += 1;
            }
        }
        if let Some(d) = &debug {
            let mut insert_line = tx.prepare(
                "INSERT INTO line(binary_id, addr, end_addr, file_id, line, col) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            let file_ids: Vec<i64> = d.files.iter().map(|f| db.file_id(f)).collect::<Result<_>>()?;
            for l in &d.lines {
                insert_line.execute(params![
                    binary_id,
                    l.addr as i64,
                    l.end as i64,
                    file_ids[l.file as usize],
                    l.line,
                    l.col
                ])?;
            }
            stats.lines = d.lines.len();
        }
    }
    tx.commit()?;
    abyss_db::relocate::drop_unused_objects(db);
    Ok(stats)
}

#[derive(Debug, Default, Clone)]
pub struct FactStats {
    pub fragments: usize,
    pub functions: usize,
    pub ir_functions: usize,
    pub lto_functions: usize,
    pub call_edges: usize,
    pub records: usize,
    pub loops: usize,
    pub remarks: usize,
    pub missed_remarks: usize,
    /// Findings of the clang static analyzer.
    pub static_findings: usize,
    /// Findings of abyss's own checks.
    pub check_findings: usize,
    /// Sources the clang static analyzer started on and did not finish.
    pub analyzer_stopped: Vec<String>,
    pub skipped: Vec<String>,
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

fn int_of(v: &Value, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap_or(0)
}

fn bool_of(v: &Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

/// Replace everything the report holds from a variant's fragment directory with its
/// current contents. Fragments are the whole truth for a variant: a translation unit
/// that is not recompiled keeps its fragment, so re-reading all of them is correct after
/// an incremental build.
pub fn ingest_variant_facts(db: &Db, variant_id: i64, dir: &Path) -> Result<FactStats> {
    let mut stats = FactStats::default();
    let mut jsonl = Vec::new();
    let mut sarif = Vec::new();
    let mut checks = Vec::new();
    let mut stopped = Vec::new();
    let mut yaml = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            if name.ends_with(".abyss.jsonl") {
                jsonl.push(path);
            } else if name.ends_with(".sarif") {
                sarif.push(path);
            } else if name.ends_with(".check.jsonl") {
                checks.push(path);
            } else if name.ends_with(".analyzer-stopped") {
                stopped.push(path);
            } else if name.ends_with(".opt.yaml") {
                yaml.push(path);
            }
        }
    }
    jsonl.sort();
    sarif.sort();
    checks.sort();
    stopped.sort();
    yaml.sort();

    let tx = db.conn.unchecked_transaction()?;
    for table in ["src_function", "ir_function", "call_edge", "inlined_call", "src_loop", "record", "global_var", "remark"] {
        tx.execute(&format!("DELETE FROM {table} WHERE variant_id = ?1"), params![variant_id])?;
    }
    tx.execute("DELETE FROM finding WHERE variant_id = ?1 AND facet = 'static'", params![variant_id])?;

    let mut seen_records: HashSet<(String, String, i64)> = HashSet::new();
    let mut seen_functions: HashSet<(String, String)> = HashSet::new();
    let mut seen_globals: HashSet<(String, String)> = HashSet::new();
    let mut seen_calls: HashSet<(String, String, String, i64)> = HashSet::new();

    for path in &jsonl {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                stats.skipped.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        stats.fragments += 1;
        for (lineno, line) in text.lines().enumerate() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                // A fragment cut short by a failed compile: keep what parsed.
                stats.skipped.push(format!("{}:{}: not JSON", path.display(), lineno + 1));
                break;
            };
            match str_of(&v, "k") {
                "tu" => {
                    if int_of(&v, "v") != 1 {
                        stats.skipped.push(format!("{}: fragment format {}", path.display(), int_of(&v, "v")));
                        break;
                    }
                }
                "fn" => {
                    let file = str_of(&v, "file");
                    if !seen_functions.insert((str_of(&v, "name").to_string(), file.to_string())) {
                        continue;
                    }
                    let mut params_text = v
                        .get("params")
                        .and_then(|p| p.as_array())
                        .map(|a| {
                            a.iter()
                                .map(|p| {
                                    let (t, n) = (str_of(p, "t"), str_of(p, "n"));
                                    if n.is_empty() {
                                        t.to_string()
                                    } else if t.ends_with('*') {
                                        format!("{t}{n}")
                                    } else {
                                        format!("{t} {n}")
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    if bool_of(&v, "variadic") {
                        params_text.push_str(if params_text.is_empty() { "..." } else { ", ..." });
                    }
                    if params_text.is_empty() {
                        params_text.push_str("void");
                    }
                    let signature = format!("{} {}({})", str_of(&v, "ret"), str_of(&v, "display"), params_text);
                    tx.execute(
                        "INSERT INTO src_function(variant_id, name, display, file_id, line, end_line, signature,
                                                  is_static, is_inline, complexity)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                        params![
                            variant_id,
                            str_of(&v, "name"),
                            str_of(&v, "display"),
                            db.opt_file_id(Some(file))?,
                            int_of(&v, "line"),
                            int_of(&v, "end"),
                            signature,
                            bool_of(&v, "static"),
                            bool_of(&v, "inline"),
                            int_of(&v, "cx")
                        ],
                    )?;
                    stats.functions += 1;
                }
                "call" => {
                    let callee = v.get("to").and_then(|x| x.as_str());
                    let key = (
                        str_of(&v, "from").to_string(),
                        callee.unwrap_or("").to_string(),
                        str_of(&v, "file").to_string(),
                        int_of(&v, "line") * 10_000 + int_of(&v, "col"),
                    );
                    if !seen_calls.insert(key) {
                        continue;
                    }
                    tx.execute(
                        "INSERT INTO call_edge(variant_id, source, caller, callee, kind, file_id, line)
                         VALUES (?1, 'ast', ?2, ?3, ?4, ?5, ?6)",
                        params![
                            variant_id,
                            str_of(&v, "from"),
                            callee,
                            str_of(&v, "kind"),
                            db.opt_file_id(Some(str_of(&v, "file")))?,
                            int_of(&v, "line")
                        ],
                    )?;
                    stats.call_edges += 1;
                }
                "rec" => {
                    let key = (str_of(&v, "name").to_string(), str_of(&v, "file").to_string(), int_of(&v, "line"));
                    if !seen_records.insert(key) {
                        continue;
                    }
                    tx.execute(
                        "INSERT INTO record(variant_id, name, kind, file_id, line, size, align, padding)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            variant_id,
                            str_of(&v, "name"),
                            str_of(&v, "kind"),
                            db.opt_file_id(Some(str_of(&v, "file")))?,
                            int_of(&v, "line"),
                            int_of(&v, "size"),
                            int_of(&v, "align"),
                            v.get("pad").and_then(|p| p.as_i64())
                        ],
                    )?;
                    let record_id = tx.last_insert_rowid();
                    if let Some(fields) = v.get("fields").and_then(|f| f.as_array()) {
                        for (idx, f) in fields.iter().enumerate() {
                            tx.execute(
                                "INSERT INTO record_field(record_id, idx, name, type, offset_bits, size_bits)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![record_id, idx as i64, str_of(f, "n"), str_of(f, "t"), int_of(f, "off"), int_of(f, "bits")],
                            )?;
                        }
                    }
                    stats.records += 1;
                }
                "gv" => {
                    if !seen_globals.insert((str_of(&v, "name").to_string(), str_of(&v, "file").to_string())) {
                        continue;
                    }
                    tx.execute(
                        "INSERT INTO global_var(variant_id, name, display, file_id, line, type, size, is_static, is_const)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                        params![
                            variant_id,
                            str_of(&v, "name"),
                            str_of(&v, "display"),
                            db.opt_file_id(Some(str_of(&v, "file")))?,
                            int_of(&v, "line"),
                            str_of(&v, "type"),
                            int_of(&v, "size"),
                            bool_of(&v, "static"),
                            bool_of(&v, "const")
                        ],
                    )?;
                }
                "ir" => {
                    let phase = str_of(&v, "phase");
                    let name = str_of(&v, "name");
                    let attrs = v
                        .get("attrs")
                        .and_then(|a| a.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
                        .unwrap_or_default();
                    tx.execute(
                        "INSERT INTO ir_function(variant_id, phase, name, file_id, line, insts, blocks, loops,
                                                 max_loop_depth, allocas, alloca_bytes, loads, stores, calls,
                                                 indirect_calls, attrs)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                        params![
                            variant_id,
                            phase,
                            name,
                            db.opt_file_id(v.get("file").and_then(|f| f.as_str()))?,
                            v.get("line").and_then(|l| l.as_i64()),
                            int_of(&v, "insts"),
                            int_of(&v, "blocks"),
                            int_of(&v, "loops"),
                            int_of(&v, "depth"),
                            int_of(&v, "allocas"),
                            int_of(&v, "alloca_bytes"),
                            int_of(&v, "loads"),
                            int_of(&v, "stores"),
                            int_of(&v, "calls"),
                            int_of(&v, "icalls"),
                            attrs
                        ],
                    )?;
                    if phase == "lto" {
                        stats.lto_functions += 1;
                    } else {
                        stats.ir_functions += 1;
                    }
                    let source = format!("ir-{phase}");
                    if let Some(callees) = v.get("callees").and_then(|c| c.as_array()) {
                        for callee in callees.iter().filter_map(|c| c.as_str()) {
                            tx.execute(
                                "INSERT INTO call_edge(variant_id, source, caller, callee, kind, file_id, line)
                                 VALUES (?1, ?2, ?3, ?4, 'direct', NULL, NULL)",
                                params![variant_id, source, name, callee],
                            )?;
                        }
                    }
                    if let Some(lines) = v.get("icall_lines").and_then(|c| c.as_array()) {
                        for line in lines.iter().filter_map(|c| c.as_i64()) {
                            tx.execute(
                                "INSERT INTO call_edge(variant_id, source, caller, callee, kind, file_id, line)
                                 VALUES (?1, ?2, ?3, NULL, 'indirect', ?4, ?5)",
                                params![variant_id, source, name, db.opt_file_id(v.get("file").and_then(|f| f.as_str()))?, line],
                            )?;
                        }
                    }
                    if let Some(inlined) = v.get("inlined").and_then(|c| c.as_array()) {
                        for site in inlined {
                            tx.execute(
                                "INSERT INTO inlined_call(variant_id, phase, caller, callee, file_id, line)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![
                                    variant_id,
                                    phase,
                                    name,
                                    str_of(site, "callee"),
                                    db.opt_file_id(Some(str_of(site, "file")))?,
                                    int_of(site, "line")
                                ],
                            )?;
                        }
                    }
                }
                "loop" => {
                    tx.execute(
                        "INSERT INTO src_loop(variant_id, phase, function, file_id, line, depth, blocks, inlined)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            variant_id,
                            str_of(&v, "phase"),
                            str_of(&v, "fn"),
                            db.opt_file_id(v.get("file").and_then(|f| f.as_str()))?,
                            v.get("line").and_then(|l| l.as_i64()),
                            int_of(&v, "depth"),
                            int_of(&v, "blocks"),
                            bool_of(&v, "inlined")
                        ],
                    )?;
                    stats.loops += 1;
                }
                _ => {}
            }
        }
    }

    // Optimization remarks. File names in them are as given on the command line, so
    // each record file comes with a .meta.json that records the compile's directory.
    let mut seen_remarks: HashSet<String> = HashSet::new();
    for path in &yaml {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        let cwd = meta_cwd(path, ".opt.yaml");
        for r in remarks::parse(&text) {
            if !remarks::is_interesting(&r) {
                continue;
            }
            let file = if r.file.is_empty() { None } else { Some(normalize_path(&cwd, &r.file)) };
            let key = format!("{}|{}|{}|{}|{:?}|{}|{}", r.kind, r.pass, r.name, r.function, file, r.line, r.message);
            if !seen_remarks.insert(key) {
                continue;
            }
            tx.execute(
                "INSERT INTO remark(variant_id, kind, pass, name, function, file_id, line, col, message)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![variant_id, r.kind, r.pass, r.name, r.function, db.opt_file_id(file.as_deref())?, r.line, r.col, r.message],
            )?;
            stats.remarks += 1;
            if r.kind == "missed" {
                stats.missed_remarks += 1;
            }
        }
    }
    tx.commit()?;

    // Static analyzer results. Done after the commit above so findings can be attributed
    // to the enclosing function through src_function.
    let mut seen_findings: HashSet<String> = HashSet::new();
    for path in &sarif {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        let Ok(doc) = serde_json::from_str::<Value>(&text) else {
            stats.skipped.push(format!("{}: not JSON", path.display()));
            continue;
        };
        for finding in sarif_findings(db, variant_id, &doc)? {
            let key = format!(
                "{}|{}|{}|{}",
                finding.rule,
                finding.file.as_deref().unwrap_or(""),
                finding.line.unwrap_or(0),
                finding.col.unwrap_or(0)
            );
            if seen_findings.insert(key) {
                db.add_finding(&finding)?;
                stats.static_findings += 1;
            }
        }
    }

    // Sources on which the static analyzer did not finish: it has no findings for
    // them, and the count above does not say why.
    for path in &stopped {
        if let Ok(source) = std::fs::read_to_string(path) {
            stats.analyzer_stopped.push(source.trim().to_string());
        }
    }

    // abyss's own checks: static findings as well, told apart by their rule, which
    // begins with `abyss.`. A function in a header is checked in every unit that
    // includes it, and is reported once.
    for path in &checks {
        let checked = match abyss_check::read_findings(path) {
            Ok(checked) => checked,
            Err(e) => {
                stats.skipped.push(format!("{e:#}"));
                continue;
            }
        };
        for problem in checked.problems.iter().take(2) {
            stats.skipped.push(format!("not checked: {problem}"));
        }
        for found in checked.findings {
            if !seen_findings.insert(format!("{}|{}|{}|{}", found.rule, found.file, found.line, found.col)) {
                continue;
            }
            let function = Some(found.function.clone()).filter(|name| !name.is_empty());
            let frames = found
                .notes
                .iter()
                .map(|note| NewFrame {
                    stack: "note".into(),
                    function: function.clone(),
                    file: Some(found.file.clone()),
                    line: Some(i64::from(note.line)),
                    note: Some(note.text.clone()),
                    ..Default::default()
                })
                .collect();
            db.add_finding(&NewFinding {
                facet: "static".into(),
                rule: found.rule,
                severity: found.severity,
                message: found.message,
                file: Some(found.file),
                line: Some(i64::from(found.line)),
                col: Some(i64::from(found.col)),
                function,
                variant_id: Some(variant_id),
                run_id: None,
                detail: None,
                frames,
            })?;
            stats.check_findings += 1;
        }
    }
    Ok(stats)
}

/// Working directory of the compile that produced `<stem><suffix>`, from `<stem>.meta.json`.
fn meta_cwd(path: &Path, suffix: &str) -> String {
    let name = path.to_string_lossy();
    let meta = format!("{}.meta.json", name.strip_suffix(suffix).unwrap_or(&name));
    std::fs::read_to_string(meta)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .map(|v| str_of(&v, "cwd").to_string())
        .unwrap_or_default()
}

fn uri_to_path(uri: &str) -> String {
    let raw = uri.strip_prefix("file://").unwrap_or(uri);
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&raw[i + 1..i + 3], 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    normalize_path("", &String::from_utf8_lossy(&out))
}

fn sarif_location(loc: &Value) -> (Option<String>, Option<i64>, Option<i64>) {
    let phys = loc.get("physicalLocation");
    let file = phys
        .and_then(|p| p.get("artifactLocation"))
        .and_then(|a| a.get("uri"))
        .and_then(|u| u.as_str())
        .map(uri_to_path);
    let region = phys.and_then(|p| p.get("region"));
    (
        file,
        region.and_then(|r| r.get("startLine")).and_then(|l| l.as_i64()),
        region.and_then(|r| r.get("startColumn")).and_then(|l| l.as_i64()),
    )
}

fn sarif_findings(db: &Db, variant_id: i64, doc: &Value) -> Result<Vec<NewFinding>> {
    let mut out = Vec::new();
    let mut function_cache: HashMap<(String, i64), Option<String>> = HashMap::new();
    let mut enclosing = |file: &Option<String>, line: Option<i64>| -> Result<Option<String>> {
        let (Some(file), Some(line)) = (file, line) else { return Ok(None) };
        if let Some(hit) = function_cache.get(&(file.clone(), line)) {
            return Ok(hit.clone());
        }
        let name = db.scalar_text(
            "SELECT s.name FROM src_function s JOIN file f ON f.id = s.file_id
             WHERE s.variant_id = ?1 AND f.path = ?2 AND s.line <= ?3 AND s.end_line >= ?3
             ORDER BY s.line DESC LIMIT 1",
            &[abyss_db::int(variant_id), abyss_db::text(file.clone()), abyss_db::int(line)],
        )?;
        function_cache.insert((file.clone(), line), name.clone());
        Ok(name)
    };
    for run in doc.get("runs").and_then(|r| r.as_array()).into_iter().flatten() {
        for result in run.get("results").and_then(|r| r.as_array()).into_iter().flatten() {
            let (file, line, col) = result
                .get("locations")
                .and_then(|l| l.as_array())
                .and_then(|l| l.first())
                .map(sarif_location)
                .unwrap_or((None, None, None));
            let mut frames = Vec::new();
            let steps = result
                .get("codeFlows")
                .and_then(|c| c.as_array())
                .and_then(|c| c.first())
                .and_then(|c| c.get("threadFlows"))
                .and_then(|t| t.as_array())
                .and_then(|t| t.first())
                .and_then(|t| t.get("locations"))
                .and_then(|l| l.as_array());
            for step in steps.into_iter().flatten().take(64) {
                let Some(loc) = step.get("location") else { continue };
                let (step_file, step_line, _) = sarif_location(loc);
                frames.push(NewFrame {
                    stack: "path".into(),
                    function: enclosing(&step_file, step_line)?,
                    file: step_file,
                    line: step_line,
                    note: loc.get("message").and_then(|m| m.get("text")).and_then(|t| t.as_str()).map(|s| s.to_string()),
                    ..Default::default()
                });
            }
            out.push(NewFinding {
                facet: "static".into(),
                rule: str_of(result, "ruleId").to_string(),
                severity: match str_of(result, "level") {
                    "error" => "error",
                    "note" => "note",
                    _ => "warning",
                }
                .into(),
                message: result.get("message").and_then(|m| m.get("text")).and_then(|t| t.as_str()).unwrap_or("").to_string(),
                function: enclosing(&file, line)?,
                file,
                line,
                col,
                variant_id: Some(variant_id),
                run_id: None,
                detail: None,
                frames,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_file_uris() {
        assert_eq!(uri_to_path("file:///a/b%20c/d.c"), "/a/b c/d.c");
        assert_eq!(uri_to_path("/plain/./x.c"), "/plain/x.c");
    }

    #[test]
    fn the_findings_of_abyss_own_checks_are_static_findings_with_their_notes() {
        let dir = std::env::temp_dir().join(format!("abyss-index-checks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let finding = |line: u32| abyss_check::Finding {
            rule: "abyss.array-index".into(),
            severity: "warning".into(),
            file: "/src/a.c".into(),
            line,
            col: 7,
            function: "fill".into(),
            message: "the index reaches 10, outside 'a', which has 10 elements".into(),
            notes: vec![abyss_check::Note { line: line - 1, text: "'i' goes from 0 to 10 in this loop".into() }],
        };
        // A function in a header is found by every source that includes it.
        let one = abyss_check::Checked { findings: vec![finding(12), finding(40)], functions: 3, problems: vec![] };
        let other = abyss_check::Checked { findings: vec![finding(40)], functions: 2, problems: vec!["odd: not read".into()] };
        abyss_check::write_findings(&dir.join("aaaa.check.jsonl"), &one).unwrap();
        abyss_check::write_findings(&dir.join("bbbb.check.jsonl"), &other).unwrap();
        // One that was cut short is passed over, and said to be.
        std::fs::write(dir.join("cccc.check.jsonl"), "{\"k\":\"finding\"").unwrap();
        std::fs::write(dir.join("dddd.analyzer-stopped"), "/src/big.c\n").unwrap();

        let db = Db::open_in_memory().unwrap();
        let rev = db.ensure_revision("r1").unwrap();
        let variant = db.ensure_variant(rev, "plain", "plain", "x86_64", "-g").unwrap();
        let stats = ingest_variant_facts(&db, variant, &dir).unwrap();
        assert_eq!((stats.check_findings, stats.static_findings), (2, 0));
        assert_eq!(stats.analyzer_stopped, ["/src/big.c"]);
        assert!(stats.skipped.iter().any(|s| s.contains("not checked: odd")), "{:?}", stats.skipped);
        assert!(stats.skipped.iter().any(|s| s.contains("cccc.check.jsonl")), "{:?}", stats.skipped);
        let count = |sql: &str| db.scalar_text(sql, &[]).unwrap().unwrap();
        assert_eq!(count("SELECT count(*) || '' FROM finding WHERE facet = 'static' AND rule = 'abyss.array-index'"), "2");
        assert_eq!(count("SELECT function || ':' || line || ':' || col FROM finding ORDER BY line LIMIT 1"), "fill:12:7");
        assert_eq!(count("SELECT count(*) || '' FROM finding_frame WHERE stack = 'note' AND note LIKE '%goes from 0 to 10%'"), "2");

        // Read again, they are there once.
        let again = ingest_variant_facts(&db, variant, &dir).unwrap();
        assert_eq!(again.check_findings, 2);
        assert_eq!(count("SELECT count(*) || '' FROM finding"), "2");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
