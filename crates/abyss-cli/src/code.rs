//! Commands that look at machine code: annotated disassembly, pseudo-C, control flow.

use crate::out::Out;
use crate::show::Sel;
use abyss_db::project::Project;
use abyss_db::relocate::Places;
use abyss_db::views::{self, FunctionRef};
use abyss_db::Db;
use abyss_decomp::{InsnKind, Options};
use abyss_elf::{Image, ImageContext};
use anyhow::{anyhow, Result};
use std::collections::HashMap;

struct Target {
    image: Image,
    function: FunctionRef,
    code: Vec<u8>,
    scope: views::Scope,
}

/// The file of an indexed binary, from wherever it is on this machine: its recorded
/// path, its place in a project that has moved, or the copy kept in the report directory.
fn load_image(places: &Places, binary: &views::BinaryRef) -> Result<Image> {
    let shown = places.short(&binary.path);
    let mut changed = false;
    let mut unreadable = None;
    for path in places.binary(&binary.path, &binary.build_id) {
        match Image::load(&path) {
            Ok(image) if image.build_id == binary.build_id => return Ok(image),
            Ok(_) => changed = true,
            Err(e) => unreadable = Some(e),
        }
    }
    Err(if changed {
        anyhow!("{shown} changed since it was indexed (build id differs); run `abyss build` or `abyss index` again")
    } else if let Some(e) = unreadable {
        e
    } else if places.moved() {
        anyhow!(
            "{shown} is not on this machine, and the report directory holds no copy of it; the report was written \
             elsewhere, by an abyss that did not keep one (index the binary again there, then copy .abyss)"
        )
    } else {
        anyhow!("{shown} is missing (deleted or moved since it was indexed); run `abyss build` or `abyss index` again")
    })
}

fn load(db: &Db, sel: &Sel, places: &Places, name: &str) -> Result<Target> {
    let scope = sel.scope(db)?;
    let binary = views::resolve_binary(db, &scope, sel.binary)?;
    let function = views::find_function(db, binary.id, name)?;
    let image = load_image(places, &binary)?;
    let code = image
        .read(function.addr, function.size as usize)
        .ok_or_else(|| anyhow!("the bytes of {} are not in the file", function.display))?
        .to_vec();
    Ok(Target { image, function, code, scope })
}

fn name_for(image: &Image, addr: u64) -> Option<String> {
    if let Some(n) = image.plt.get(&addr) {
        return Some(format!("{n}@plt"));
    }
    let f = image.function_containing(addr)?;
    let name = abyss_elf::demangle(&f.name);
    Some(if f.addr == addr { name } else { format!("{name}+{:#x}", addr - f.addr) })
}

/// Source text of the lines a function was compiled from, keyed by (file, line).
struct Sources<'a> {
    places: &'a Places,
    files: HashMap<String, Option<Vec<String>>>,
}

impl Sources<'_> {
    fn line(&mut self, file: &str, line: i64) -> Option<String> {
        let places = self.places;
        let lines = self.files.entry(file.to_string()).or_insert_with(|| {
            let path = places.source(file)?;
            std::fs::read(path).ok().map(|bytes| String::from_utf8_lossy(&bytes).lines().map(|l| l.to_string()).collect())
        });
        lines.as_ref()?.get((line - 1).max(0) as usize).cloned()
    }
}

pub fn dis(project: &Project, sel: &Sel, out: &Out, name: &str, with_source: bool) -> Result<()> {
    let db = project.open_db_readonly()?;
    let t = load(&db, sel, out.places(), name)?;
    let insns = abyss_decomp::disassemble(t.image.arch, &t.code, t.function.addr);

    // Line table rows covering the function, and samples per address if a profile exists.
    let lines = views::function_lines(t.function.binary_id, t.function.addr, t.function.size).all(&db)?;
    let mut line_at: HashMap<u64, (String, i64)> = HashMap::new();
    for r in &lines.rows {
        line_at.insert(r[0].as_i64().unwrap_or(0) as u64, (r[2].show(), r[3].as_i64().unwrap_or(0)));
    }
    let inlined = views::function_inline_sites(t.function.id).all(&db)?;
    let mut samples: HashMap<u64, i64> = HashMap::new();
    let mut total_samples = 0i64;
    let profile = views::latest_profile_run(&db, t.scope.variant_id)?;
    if let Some(run) = profile {
        for r in views::prof_addrs(run, t.function.id).all(&db)?.rows {
            let n = r[1].as_i64().unwrap_or(0);
            samples.insert(r[0].as_i64().unwrap_or(0) as u64, n);
            total_samples += n;
        }
    }

    let limit = out.rows(300);
    let shown: Vec<_> = insns.iter().skip(out.offset).take(limit).collect();
    if out.json {
        let rows: Vec<serde_json::Value> = shown
            .iter()
            .map(|i| {
                serde_json::json!({
                    "addr": format!("{:#x}", i.addr),
                    "len": i.len,
                    "text": i.text,
                    "target": i.target.map(|a| format!("{a:#x}")),
                    "target_name": i.target.and_then(|a| name_for(&t.image, a)),
                    "line": line_at.get(&i.addr).map(|(f, l)| format!("{}:{l}", out.short(f))),
                    "samples": samples.get(&i.addr),
                })
            })
            .collect();
        println!("{}", serde_json::json!({ "function": t.function.display, "insns": rows, "more": insns.len().saturating_sub(out.offset + shown.len()) }));
        return Ok(());
    }

    println!(
        "{} at {:#x}, {} bytes, {} instructions ({}, {})",
        t.function.display,
        t.function.addr,
        t.function.size,
        insns.len(),
        abyss_elf::arch_name(t.image.arch),
        t.scope.variant
    );
    if total_samples > 0 {
        println!("samples column: self samples of profile run {} ({total_samples} in this function)", profile.unwrap_or(0));
    }
    let mut sources = Sources { places: out.places(), files: HashMap::new() };
    let mut last_line: Option<(String, i64)> = None;
    let mut last_inline = String::new();
    for insn in shown {
        if let Some((file, line)) = line_at.get(&insn.addr) {
            if last_line.as_ref() != Some(&(file.clone(), *line)) {
                if with_source {
                    let text = sources.line(file, *line).unwrap_or_default();
                    println!("  ; {}:{line}  {}", out.short(file), text.trim());
                }
                last_line = Some((file.clone(), *line));
            }
        }
        let chain: Vec<String> = inlined
            .rows
            .iter()
            .filter(|r| {
                let (low, high) = (r[0].as_i64().unwrap_or(0) as u64, r[1].as_i64().unwrap_or(0) as u64);
                insn.addr >= low && insn.addr < high
            })
            .map(|r| r[2].show())
            .collect();
        let chain = chain.join(" > ");
        if chain != last_inline {
            if !chain.is_empty() {
                println!("  ; inlined: {chain}");
            } else {
                println!("  ; end of inlined code");
            }
            last_inline = chain;
        }
        let mut text = insn.text.clone();
        if let Some(target) = insn.target {
            let inside = target >= t.function.addr && target < t.function.addr + t.function.size;
            if !inside || insn.kind == InsnKind::Call {
                if let Some(n) = name_for(&t.image, target) {
                    text.push_str(&format!("  <{n}>"));
                }
            }
        }
        if total_samples > 0 {
            let n = samples.get(&insn.addr).copied().unwrap_or(0);
            let col = if n > 0 { format!("{n:>6}") } else { "      ".to_string() };
            println!("{col}  {:#x}:  {text}", insn.addr);
        } else {
            println!("  {:#x}:  {text}", insn.addr);
        }
    }
    let more = insns.len().saturating_sub(out.offset + limit);
    if more > 0 {
        println!("… {more} more instructions (raise --limit or use --offset)");
    }
    Ok(())
}

pub fn dec(project: &Project, sel: &Sel, out: &Out, name: &str, addrs: bool, lines: bool) -> Result<()> {
    let db = project.open_db_readonly()?;
    let t = load(&db, sel, out.places(), name)?;
    let debug = if t.image.has_dwarf { t.image.debug().ok() } else { None };
    let info = debug.as_ref().and_then(|d| d.function_at(t.function.addr));
    let empty_types = abyss_decomp::TypeTable::default();
    let types = debug.as_ref().map(|d| &d.types).unwrap_or(&empty_types);
    let ctx = ImageContext { image: &t.image, debug: debug.as_ref() };
    let opts = Options { show_addrs: addrs, show_lines: lines, ..Options::default() };
    let result = abyss_decomp::decompile(t.image.arch, &t.code, t.function.addr, info.and_then(|f| f.known_info()), types, &ctx, &opts);

    if out.json {
        println!(
            "{}",
            serde_json::json!({
                "function": t.function.display,
                "text": result.text,
                "warnings": result.warnings,
                "stats": { "insns": result.stats.insns, "blocks": result.stats.blocks, "gotos": result.stats.gotos, "unlifted": result.stats.unlifted },
                "lines": result.lines.iter().map(|l| serde_json::json!({
                    "line": l.line, "addrs": l.addrs.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>() })).collect::<Vec<_>>(),
            })
        );
        return Ok(());
    }
    println!(
        "// {} at {:#x} ({}, {}): {} instructions, {} blocks{}{}",
        t.function.display,
        t.function.addr,
        abyss_elf::arch_name(t.image.arch),
        t.scope.variant,
        result.stats.insns,
        result.stats.blocks,
        if result.stats.gotos > 0 { format!(", {} gotos", result.stats.gotos) } else { String::new() },
        if info.is_none() { ", no debug info (names are synthesized)" } else { "" }
    );
    for w in &result.warnings {
        println!("// warning: {w}");
    }
    let limit = out.rows(400);
    let total = result.text.lines().count();
    for line in result.text.lines().skip(out.offset).take(limit) {
        println!("{line}");
    }
    if total > out.offset + limit {
        println!("// … {} more lines (raise --limit or use --offset)", total - out.offset - limit);
    }
    Ok(())
}

pub fn cfg(project: &Project, sel: &Sel, out: &Out, name: &str) -> Result<()> {
    let db = project.open_db_readonly()?;
    let t = load(&db, sel, out.places(), name)?;
    let ctx = ImageContext { image: &t.image, debug: None };
    let blocks = abyss_decomp::control_flow(t.image.arch, &t.code, t.function.addr, &ctx);
    let rows = blocks
        .iter()
        .map(|b| {
            vec![
                abyss_db::Cell::Text(format!("{:#x}", b.start)),
                abyss_db::Cell::Int((b.end - b.start) as i64),
                abyss_db::Cell::Text(b.succs.iter().map(|s| format!("{s:#x}")).collect::<Vec<_>>().join(" ")),
                abyss_db::Cell::Text(if b.exits { "exit".into() } else { String::new() }),
            ]
        })
        .skip(out.offset)
        .take(out.rows(200))
        .collect::<Vec<_>>();
    let more = blocks.len().saturating_sub(out.offset + rows.len());
    if !out.json {
        println!("{}: {} basic blocks", t.function.display, blocks.len());
    }
    out.table(
        abyss_db::Table { cols: vec!["block".into(), "bytes".into(), "successors".into(), "kind".into()], rows, more },
        "no blocks (the function has no decodable code)",
    );
    Ok(())
}
