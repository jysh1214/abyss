//! Robustness corpus: every function of a statically linked libc, both architectures.
//!
//! The binaries are too big to check in. Build them with `tests/fixtures/build.sh corpus
//! <dir>` and point `ABYSS_DECOMP_CORPUS` at that directory:
//!
//! ```text
//! ABYSS_DECOMP_CORPUS=/path/to/dir cargo test -p abyss-decomp --test corpus -- --nocapture
//! ```
//!
//! Without the variable the corpus tests pass trivially; the random-input tests always
//! run.

mod common;

use abyss_decomp::{
    caught_panics, control_flow, decompile, disassemble, Arch, NoContext, Options, TypeTable,
};
use std::time::{Duration, Instant};

fn corpus(name: &str) -> Option<common::Image> {
    let dir = std::env::var("ABYSS_DECOMP_CORPUS").ok()?;
    let path = format!("{dir}/{name}");
    match common::Image::load(&path) {
        Ok(i) => Some(i),
        Err(e) => panic!("ABYSS_DECOMP_CORPUS is set but {path} cannot be loaded: {e}"),
    }
}

fn run_corpus(name: &str) {
    let Some(img) = corpus(name) else {
        eprintln!("corpus {name}: skipped (ABYSS_DECOMP_CORPUS not set)");
        return;
    };
    let before = caught_panics();
    let types = TypeTable::default();
    let opts = Options::default();
    let (mut n, mut zero_goto, mut with_unlifted, mut with_warn, mut listing) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    let (mut insns, mut unlifted, mut gotos) = (0usize, 0usize, 0usize);
    let mut slowest = (Duration::ZERO, String::new(), 0usize);
    let mut total = Duration::ZERO;
    let mut over_100ms = 0usize;
    for f in &img.funcs {
        let code = img.code(f);
        if code.is_empty() {
            continue;
        }
        n += 1;
        let t0 = Instant::now();
        let blocks = control_flow(img.arch, code, f.addr, &img);
        let d = decompile(img.arch, code, f.addr, None, &types, &img, &opts);
        let dt = t0.elapsed();
        total += dt;
        if dt > Duration::from_millis(100) {
            over_100ms += 1;
        }
        if dt > slowest.0 {
            slowest = (dt, f.name.clone(), d.stats.insns);
        }
        assert!(
            !blocks.is_empty() || d.stats.insns == 0,
            "{}: empty control-flow graph",
            f.name
        );
        // Blocks are sorted, disjoint and inside the function.
        for w in blocks.windows(2) {
            assert!(w[0].end <= w[1].start, "{}: overlapping blocks", f.name);
        }
        for b in &blocks {
            assert!(
                b.start >= f.addr && b.end <= f.addr + f.size,
                "{}: block outside function",
                f.name
            );
            for s in &b.succs {
                assert!(
                    blocks.iter().any(|x| x.start == *s),
                    "{}: successor {s:#x} is not a block",
                    f.name
                );
            }
        }
        // Every mapped line exists and maps to instruction addresses of this function.
        let nlines = d.text.lines().count() as u32;
        for l in &d.lines {
            assert!(l.line < nlines, "{}: line map beyond text", f.name);
            for a in &l.addrs {
                assert!(
                    *a >= f.addr && *a <= f.addr + f.size,
                    "{}: mapped address {a:#x} outside function",
                    f.name
                );
            }
        }
        // Nothing with a side effect may disappear: every reachable call instruction
        // must be behind some output line, and so must every return of a function
        // that returns a value.
        if !d
            .warnings
            .iter()
            .any(|w| w.contains("not decompiled") || w.contains("internal error"))
        {
            let mapped: std::collections::HashSet<u64> = d
                .lines
                .iter()
                .flat_map(|l| l.addrs.iter().copied())
                .collect();
            let returns_value = d.text.contains("return ");
            for i in disassemble(img.arch, code, f.addr) {
                if !blocks.iter().any(|b| i.addr >= b.start && i.addr < b.end) {
                    continue;
                }
                let must = match i.kind {
                    abyss_decomp::InsnKind::Call | abyss_decomp::InsnKind::IndirectCall => true,
                    abyss_decomp::InsnKind::Ret => returns_value,
                    _ => false,
                };
                assert!(
                    !must || mapped.contains(&i.addr),
                    "{}: {} at {:#x} is missing from the output",
                    f.name,
                    i.text,
                    i.addr
                );
            }
        }
        insns += d.stats.insns;
        unlifted += d.stats.unlifted;
        gotos += d.stats.gotos;
        if d.warnings
            .iter()
            .any(|w| w.contains("not decompiled") || w.contains("internal error"))
        {
            listing += 1;
            continue;
        }
        if d.stats.gotos == 0 {
            zero_goto += 1;
        }
        if d.stats.unlifted > 0 {
            with_unlifted += 1;
        }
        if !d.warnings.is_empty() {
            with_warn += 1;
        }
        // Honesty: anything imprecise must come with a warning.
        if d.stats.unlifted > 0 || d.stats.gotos > 0 || d.text.contains("goto *") {
            assert!(
                !d.warnings.is_empty(),
                "{}: imprecise output without a warning",
                f.name
            );
        }
    }
    let panics = caught_panics() - before;
    let pct = |x: usize| 100.0 * x as f64 / n.max(1) as f64;
    println!(
        "corpus {name}: {n} functions, {insns} instructions, {panics} panics, {listing} shown as listing\n  \
         fully structured (0 gotos): {zero_goto} ({:.1}%), gotos left: {gotos}\n  \
         with __asm: {with_unlifted} ({:.1}%), unlifted instructions: {unlifted} ({:.2}% of all)\n  \
         with warnings: {with_warn} ({:.1}%)\n  \
         total {:?}, mean {:?}, over 100 ms: {over_100ms}, slowest {:?} ({} insns) {}",
        pct(zero_goto),
        pct(with_unlifted),
        100.0 * unlifted as f64 / insns.max(1) as f64,
        pct(with_warn),
        total,
        total / n.max(1) as u32,
        slowest.0,
        slowest.2,
        slowest.1
    );
    assert_eq!(panics, 0, "internal panics were caught");
    assert!(
        slowest.0 < Duration::from_secs(5),
        "slowest function took {:?}",
        slowest.0
    );
}

#[test]
fn corpus_x86_64() {
    run_corpus("static_x86");
}

#[test]
fn corpus_riscv64() {
    run_corpus("static_rv");
}

/// xorshift: deterministic pseudo-random bytes without a dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

#[test]
fn random_bytes_never_panic() {
    let before = caught_panics();
    let types = TypeTable::default();
    let opts = Options::default();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for arch in [Arch::X86_64, Arch::Riscv64] {
        for round in 0..400 {
            let len = (rng.next() % 300) as usize;
            let code = rng.bytes(len);
            let addr = 0x40_0000 + (round as u64) * 0x1000;
            let ins = disassemble(arch, &code, addr);
            let total: usize = ins.iter().map(|i| i.len as usize).sum();
            assert_eq!(
                total,
                code.len(),
                "instruction lengths must cover the input"
            );
            let _ = control_flow(arch, &code, addr, &NoContext);
            let d = decompile(arch, &code, addr, None, &types, &NoContext, &opts);
            assert!(!d.text.is_empty() || code.is_empty());
        }
    }
    assert_eq!(
        caught_panics() - before,
        0,
        "internal panics on random input"
    );
}

#[test]
fn truncated_functions_never_panic() {
    let before = caught_panics();
    let types = TypeTable::default();
    let opts = Options::default();
    for name in ["q_x86_O2", "q_x86_O0", "q_rv_O2", "q_rv_O0"] {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        let img = common::Image::load(&path).expect("fixture");
        for f in &img.funcs {
            let code = img.code(f);
            // Every prefix of small functions, a sample of prefixes of large ones.
            let step = (code.len() / 40).max(1);
            let mut cut = 0;
            while cut < code.len() {
                let part = &code[..cut];
                let ins = disassemble(img.arch, part, f.addr);
                assert_eq!(
                    ins.iter().map(|i| i.len as usize).sum::<usize>(),
                    part.len()
                );
                let _ = control_flow(img.arch, part, f.addr, &img);
                let _ = decompile(img.arch, part, f.addr, None, &types, &img, &opts);
                cut += step;
            }
        }
    }
    assert_eq!(
        caught_panics() - before,
        0,
        "internal panics on truncated input"
    );
}

#[test]
fn huge_function_is_not_decompiled() {
    // 30k nops: above the default max_insns, must come back as a listing quickly.
    let code = vec![0x90u8; 30_000];
    let t0 = Instant::now();
    let d = decompile(
        Arch::X86_64,
        &code,
        0x1000,
        None,
        &TypeTable::default(),
        &NoContext,
        &Options::default(),
    );
    assert!(d.warnings.iter().any(|w| w.contains("not decompiled")));
    assert!(t0.elapsed() < Duration::from_secs(5));
}
