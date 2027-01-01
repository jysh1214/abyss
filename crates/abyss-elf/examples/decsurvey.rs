//! Decompile every function of the given ELF files and write one JSON line per function:
//! size, time, what the decompiler warned about, and the pseudo-C itself. The input for
//! judging output quality across a corpus: `decsurvey <elf>... > survey.jsonl`.
use abyss_decomp::{decompile, Options, TypeTable};
use abyss_elf::{Image, ImageContext};
use std::io::Write;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let out = std::io::stdout();
    let mut out = std::io::BufWriter::new(out.lock());
    for path in std::env::args().skip(1) {
        let image = match Image::load(std::path::Path::new(&path)) {
            Ok(image) => image,
            Err(e) => {
                eprintln!("skipped {path}: {e:#}");
                continue;
            }
        };
        let debug = if image.has_dwarf { image.debug().ok() } else { None };
        let empty = TypeTable::default();
        let types = debug.as_ref().map(|d| &d.types).unwrap_or(&empty);
        let ctx = ImageContext { image: &image, debug: debug.as_ref() };
        for f in &image.functions {
            let Some(code) = image.read(f.addr, f.size as usize) else { continue };
            if code.is_empty() {
                continue;
            }
            let info = debug.as_ref().and_then(|d| d.function_at(f.addr));
            let started = Instant::now();
            let r = decompile(image.arch, code, f.addr, info.and_then(|i| i.known_info()), types, &ctx, &Options::default());
            let micros = started.elapsed().as_micros() as u64;
            let line = serde_json::json!({
                "bin": path,
                "arch": format!("{:?}", image.arch),
                "fn": abyss_elf::demangle(&f.name),
                "addr": f.addr,
                "bytes": f.size,
                "info": info.and_then(|i| i.known_info()).is_some(),
                "insns": r.stats.insns,
                "blocks": r.stats.blocks,
                "gotos": r.stats.gotos,
                "unlifted": r.stats.unlifted,
                "us": micros,
                "warnings": r.warnings,
                "text": r.text,
            });
            writeln!(out, "{line}")?;
        }
    }
    for (why, n) in abyss_decomp::goto_reasons() {
        eprintln!("goto reason\t{n}\t{why}");
    }
    Ok(())
}
