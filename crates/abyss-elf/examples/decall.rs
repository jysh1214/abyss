//! Decompile every function of an ELF file with its real debug info and report totals.
//! A robustness sweep for the DWARF glue plus the decompiler: `decall <elf>...`.
use abyss_decomp::{decompile, Options, TypeTable};
use abyss_elf::{Image, ImageContext};
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    for path in std::env::args().skip(1) {
        let image = Image::load(std::path::Path::new(&path))?;
        let debug = if image.has_dwarf { image.debug().ok() } else { None };
        let empty = TypeTable::default();
        let types = debug.as_ref().map(|d| &d.types).unwrap_or(&empty);
        let ctx = ImageContext { image: &image, debug: debug.as_ref() };
        let (mut n, mut with_info, mut gotos, mut clean, mut warned, mut unlifted, mut fallback) = (0, 0, 0, 0, 0, 0, 0);
        let mut slowest = (0u128, String::new());
        let started = Instant::now();
        for f in &image.functions {
            let Some(code) = image.read(f.addr, f.size as usize) else { continue };
            let info = debug.as_ref().and_then(|d| d.function_at(f.addr));
            let t = Instant::now();
            let r = decompile(image.arch, code, f.addr, info.and_then(|i| i.known_info()), types, &ctx, &Options::default());
            let ms = t.elapsed().as_millis();
            if ms > slowest.0 {
                slowest = (ms, f.name.clone());
            }
            n += 1;
            with_info += info.is_some() as usize;
            gotos += r.stats.gotos;
            clean += (r.stats.gotos == 0) as usize;
            warned += (!r.warnings.is_empty()) as usize;
            unlifted += r.stats.unlifted;
            fallback += r.warnings.iter().any(|w| w.contains("panic") || w.contains("listing")) as usize;
        }
        println!(
            "{path}: {n} functions ({with_info} with debug info) in {:.1}s; no gotos: {clean}; gotos: {gotos}; with warnings: {warned}; unlifted insns: {unlifted}; fell back to listing: {fallback}; caught panics: {}; slowest: {} ms ({})",
            started.elapsed().as_secs_f64(),
            abyss_decomp::caught_panics(),
            slowest.0,
            slowest.1
        );
    }
    Ok(())
}
