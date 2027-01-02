//! Check the bodies in files the plugin wrote: `cargo run -p abyss-check --example check -- FILE...`
fn main() {
    for path in std::env::args().skip(1) {
        match abyss_check::check_file(std::path::Path::new(&path)) {
            Ok(checked) => {
                for f in &checked.findings {
                    println!("{}:{}:{}: {} [{}] {} (in {})", f.file, f.line, f.col, f.severity, f.rule, f.message, f.function);
                    for n in &f.notes {
                        println!("    line {}: {}", n.line, n.text);
                    }
                }
                for p in &checked.problems {
                    eprintln!("problem: {p}");
                }
                eprintln!("{path}: {} functions, {} findings, {} problems", checked.functions, checked.findings.len(), checked.problems.len());
            }
            Err(e) => eprintln!("{path}: {e:#}"),
        }
    }
}
