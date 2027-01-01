//! Print what abyss-elf extracts from an ELF file: `dump <elf> [function]`.
use abyss_elf::{arch_name, var_location_text, Image};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let image = Image::load(std::path::Path::new(&args[1]))?;
    println!(
        "{} arch={} build_id={} exe={} static={} pie={} dwarf={} functions={} objects={} plt={} text={}",
        image.path.display(),
        arch_name(image.arch),
        &image.build_id[..image.build_id.len().min(16)],
        image.is_exe,
        image.is_static,
        image.is_pie,
        image.has_dwarf,
        image.functions.len(),
        image.objects.len(),
        image.plt.len(),
        image.text_size()
    );
    let mut plt: Vec<_> = image.plt.iter().collect();
    plt.sort();
    println!("plt: {}", plt.iter().take(6).map(|(a, n)| format!("{a:#x}={n}")).collect::<Vec<_>>().join(" "));
    let debug = image.debug()?;
    println!(
        "dwarf: functions={} lines={} files={} types={} stack_sizes={}",
        debug.functions.len(),
        debug.lines.len(),
        debug.files.len(),
        debug.types.types.len(),
        image.stack_sizes().len()
    );
    let want = args.get(2).map(|s| s.as_str());
    for f in &debug.functions {
        if want.is_some() && want != Some(f.info.name.as_str()) {
            continue;
        }
        let ret = f.info.ret.map(|t| debug.types.name_of(t)).unwrap_or_else(|| "?".into());
        println!(
            "{:#x}-{:#x} {} {}(...) at {}:{} frame_base={:?} inlines={}",
            f.low,
            f.high,
            ret,
            f.info.name,
            f.file.as_deref().unwrap_or("?"),
            f.line.unwrap_or(0),
            f.info.frame_base,
            f.inlines.len()
        );
        if want.is_some() {
            for (kind, vars) in [("param", &f.info.params), ("local", &f.info.locals)] {
                for v in vars {
                    let ty = v.ty.map(|t| debug.types.name_of(t)).unwrap_or_else(|| "?".into());
                    println!("  {kind} {ty} {} @ {}", v.name, var_location_text(image.arch, v));
                }
            }
            for i in &f.inlines {
                println!("  inlined {} [{:#x},{:#x}) depth {} called at {}:{}", i.callee, i.low, i.high, i.depth,
                    i.call_file.as_deref().unwrap_or("?"), i.call_line.unwrap_or(0));
            }
            if let Some(l) = debug.line_at(f.low) {
                println!("  first line: {}:{}", debug.file(l.file), l.line);
            }
        }
    }
    Ok(())
}
