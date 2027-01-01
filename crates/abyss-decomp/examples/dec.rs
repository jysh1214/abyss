//! Manual inspection tool:
//!
//! ```text
//! cargo run -p abyss-decomp --example dec -- <elf> <function> [--dis] [--cfg] [--addrs]
//! cargo run -p abyss-decomp --example dec -- <elf> --list
//! ```
//!
//! Loads one function through the ELF symbol table (no DWARF) and prints its
//! disassembly, control-flow graph or pseudo-C.

#[path = "../tests/common/mod.rs"]
mod common;

use abyss_decomp::{control_flow, decompile, disassemble, Options, TypeTable};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flags: Vec<&str> = args
        .iter()
        .filter(|a| a.starts_with("--"))
        .map(|s| s.as_str())
        .collect();
    let pos: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with("--"))
        .map(|s| s.as_str())
        .collect();
    if pos.is_empty() || (pos.len() < 2 && !flags.contains(&"--list")) {
        eprintln!("usage: dec <elf> <function> [--dis] [--cfg] [--addrs]\n       dec <elf> --list");
        std::process::exit(2);
    }
    let img = match common::Image::load(pos[0]) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    if flags.contains(&"--list") {
        for f in &img.funcs {
            println!("{:#x} {:6} {}", f.addr, f.size, f.name);
        }
        return;
    }
    let Some(f) = img.func(pos[1]) else {
        eprintln!("error: no function symbol named {}", pos[1]);
        std::process::exit(1);
    };
    let code = img.code(f);
    if flags.contains(&"--dis") {
        for i in disassemble(img.arch, code, f.addr) {
            println!(
                "{:#10x}:  {:<44} {:?}{}",
                i.addr,
                i.text,
                i.kind,
                i.target.map(|t| format!(" -> {t:#x}")).unwrap_or_default()
            );
        }
        return;
    }
    if flags.contains(&"--cfg") {
        for b in control_flow(img.arch, code, f.addr, &img) {
            let s: Vec<String> = b.succs.iter().map(|s| format!("{s:#x}")).collect();
            println!(
                "{:#x}..{:#x} -> [{}]{}",
                b.start,
                b.end,
                s.join(", "),
                if b.exits { " exit" } else { "" }
            );
        }
        return;
    }
    if flags.contains(&"--ir") {
        print!(
            "{}",
            abyss_decomp::debug_ir(img.arch, code, f.addr, None, &TypeTable::default(), &img)
        );
        return;
    }
    let opts = Options {
        show_addrs: flags.contains(&"--addrs"),
        ..Options::default()
    };
    let t0 = std::time::Instant::now();
    let d = decompile(
        img.arch,
        code,
        f.addr,
        None,
        &TypeTable::default(),
        &img,
        &opts,
    );
    let dt = t0.elapsed();
    println!("{}", d.text);
    for w in &d.warnings {
        eprintln!("warning: {w}");
    }
    eprintln!("// {:?}, {:?}", d.stats, dt);
}
