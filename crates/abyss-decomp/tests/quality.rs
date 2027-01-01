//! Quality set: property assertions and golden snapshots on the fixtures built from
//! `tests/fixtures/quality.c` (-O0 and -O2, x86-64 and RV64GC), with and without
//! debug information.
//!
//! `ABYSS_DECOMP_SHOW=1 cargo test -p abyss-decomp --test quality show -- --nocapture`
//! prints every function. `ABYSS_DECOMP_BLESS=1` rewrites the golden files.

mod common;

use abyss_decomp::*;
use common::{debug_info, types, var, WITH_INFO};

fn image(name: &str) -> common::Image {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    common::Image::load(&path).expect("fixture")
}

fn dec(img: &common::Image, func: &str) -> Decompiled {
    let f = img
        .func(func)
        .unwrap_or_else(|| panic!("no function {func}"));
    decompile(
        img.arch,
        img.code(f),
        f.addr,
        None,
        &TypeTable::default(),
        img,
        &Options::default(),
    )
}

fn dec_with(img: &common::Image, func: &str, info: &FunctionInfo, types: &TypeTable) -> Decompiled {
    let f = img
        .func(func)
        .unwrap_or_else(|| panic!("no function {func}"));
    decompile(
        img.arch,
        img.code(f),
        f.addr,
        Some(info),
        types,
        img,
        &Options::default(),
    )
}

const ALL: [&str; 4] = ["q_x86_O0", "q_x86_O2", "q_rv_O0", "q_rv_O2"];

fn count(text: &str, pat: &str) -> usize {
    text.matches(pat).count()
}

/// Number of loop statements.
fn loops(text: &str) -> usize {
    text.lines()
        .filter(|l| {
            let t = l.trim_start();
            t.starts_with("while (") || t.starts_with("for (") || t.starts_with("do {")
        })
        .count()
}

#[test]
fn show() {
    if std::env::var("ABYSS_DECOMP_SHOW").is_err() {
        return;
    }
    let only = std::env::var("ABYSS_DECOMP_SHOW").unwrap_or_default();
    let ty = types();
    for (fx, name) in WITH_INFO {
        if only != "1" && !only.contains(name) && !only.contains(fx) {
            continue;
        }
        let img = image(fx);
        let d = dec_with(&img, name, &debug_info(fx, name, &ty), &ty.t);
        println!(
            "=== {fx} {name} (debug info)\n{}\n{:?} {:?}",
            d.text, d.warnings, d.stats
        );
    }
    for fx in ALL {
        if only != "1" && !only.contains(fx) {
            continue;
        }
        let img = image(fx);
        for f in &img.funcs {
            let d = dec(&img, &f.name);
            println!(
                "=== {fx} {}\n{}\n{:?} {:?}",
                f.name, d.text, d.warnings, d.stats
            );
        }
    }
}

// ------------------------------------------------------------------ helpers

fn no_goto(d: &Decompiled) -> bool {
    d.stats.gotos == 0 && !d.text.contains("goto ")
}

/// Text after the signature line.
fn body(d: &Decompiled) -> &str {
    d.text.split_once('\n').map(|x| x.1).unwrap_or("")
}

fn signature(d: &Decompiled) -> &str {
    d.text.lines().next().unwrap_or("")
}

/// Honesty and bookkeeping invariants every result must satisfy.
fn check_invariants(img: &common::Image, name: &str, d: &Decompiled) {
    let f = img.func(name).expect("function");
    let code = img.code(f);
    assert!(
        !d.warnings.iter().any(|w| w.contains("internal error")),
        "{name}: {:?}",
        d.warnings
    );
    assert!(
        d.text.contains(name),
        "{name}: signature missing\n{}",
        d.text
    );
    assert!(
        d.stats.insns > 0 && d.stats.blocks > 0,
        "{name}: empty stats"
    );
    let nlines = d.text.lines().count() as u32;
    let mut mapped = std::collections::HashSet::new();
    for l in &d.lines {
        assert!(l.line < nlines, "{name}: line map beyond the text");
        assert!(
            l.addrs.windows(2).all(|w| w[0] < w[1]),
            "{name}: addresses must be ascending"
        );
        for a in &l.addrs {
            assert!(
                *a >= f.addr && *a < f.addr + f.size,
                "{name}: address {a:#x} outside the function"
            );
            mapped.insert(*a);
        }
    }
    // Calls (and returns of value-returning functions) never disappear.
    let blocks = control_flow(img.arch, code, f.addr, img);
    let returns_value = d.text.contains("return ");
    for i in disassemble(img.arch, code, f.addr) {
        if !blocks.iter().any(|b| i.addr >= b.start && i.addr < b.end) {
            continue;
        }
        let must = matches!(i.kind, InsnKind::Call | InsnKind::IndirectCall)
            || (i.kind == InsnKind::Ret && returns_value);
        assert!(
            !must || mapped.contains(&i.addr),
            "{name}: `{}` at {:#x} is not behind any output line\n{}",
            i.text,
            i.addr,
            d.text
        );
    }
    if d.stats.gotos > 0 || d.stats.unlifted > 0 {
        assert!(
            !d.warnings.is_empty(),
            "{name}: imprecise output needs a warning"
        );
    }
    assert_eq!(
        d.stats.gotos,
        count(&d.text, "goto L_") + count(&d.text, "goto *") - count(&d.text, "goto *"),
        "{name}: goto count"
    );
    assert_eq!(
        d.stats.unlifted,
        count(&d.text, "__asm(\""),
        "{name}: unlifted count"
    );
}

fn golden(name: &str, text: &str) {
    let path = format!("{}/tests/golden/{name}.c", env!("CARGO_MANIFEST_DIR"));
    if std::env::var("ABYSS_DECOMP_BLESS").is_ok() {
        std::fs::write(&path, format!("{text}\n")).expect("write golden");
        return;
    }
    let want = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("missing golden file {path}; run with ABYSS_DECOMP_BLESS=1"));
    assert_eq!(
        text.trim_end(),
        want.trim_end(),
        "golden mismatch for {name} (ABYSS_DECOMP_BLESS=1 rewrites it)"
    );
}

// ------------------------------------------------------------------ without debug info

#[test]
fn every_function_decompiles() {
    for fx in ALL {
        let img = image(fx);
        for f in &img.funcs {
            let d = dec(&img, &f.name);
            check_invariants(&img, &f.name, &d);
        }
    }
}

#[test]
fn straight_line_arithmetic() {
    for fx in ALL {
        let img = image(fx);
        let d = dec(&img, "arith");
        assert!(no_goto(&d) && loops(&d.text) == 0, "{fx}\n{}", d.text);
        assert!(
            d.text.contains('*') && d.text.contains('^') && d.text.contains('-'),
            "{fx}\n{}",
            d.text
        );
        assert_eq!(
            count(signature(&d), ","),
            2,
            "three parameters: {}",
            signature(&d)
        );
        assert_eq!(count(&d.text, "return"), 1);
        // 64-bit arithmetic keeps its shift and its constant.
        let d = dec(&img, "arith64");
        assert!(
            d.text.contains(">> 2") && d.text.contains("- 7"),
            "{fx}\n{}",
            d.text
        );
        assert!(signature(&d).starts_with("long "), "{}", signature(&d));
        // 32-bit unsigned: logical shift by 3, left shift by 5.
        let d = dec(&img, "mix32");
        assert!(
            d.text.contains(">> 3") && d.text.contains("<< 5") && d.text.contains('&'),
            "{fx}\n{}",
            d.text
        );
    }
}

#[test]
fn if_else_chains_and_early_returns() {
    for fx in ALL {
        let img = image(fx);
        let d = dec(&img, "classify");
        assert!(no_goto(&d) && loops(&d.text) == 0, "{fx}\n{}", d.text);
        assert!(
            count(&d.text, "if (") + count(&d.text, " ? ") >= 2,
            "{fx}\n{}",
            d.text
        );
        assert!(d.text.contains("-1"), "{fx}\n{}", d.text);
        let d = dec(&img, "early_ret");
        assert!(no_goto(&d), "{fx}\n{}", d.text);
        assert!(
            d.text.contains("-1") && d.text.contains("-2"),
            "{fx}\n{}",
            d.text
        );
        assert!(count(&d.text, "if (") >= 2, "{fx}\n{}", d.text);
        // The byte load through the pointer argument survives.
        assert!(d.text.contains("char *)arg0"), "{fx}\n{}", d.text);
    }
}

#[test]
fn counted_loop() {
    for fx in ALL {
        let img = image(fx);
        let d = dec(&img, "sum_pts");
        assert_eq!(loops(&d.text), 1, "{fx}\n{}", d.text);
        assert!(no_goto(&d), "{fx}\n{}", d.text);
        assert!(body(&d).contains(" * "), "{fx}: multiplication\n{}", d.text);
        assert!(
            d.stats.unlifted == 0 && d.warnings.is_empty(),
            "{fx}: {:?}",
            d.warnings
        );
        assert_eq!(
            count(signature(&d), ","),
            1,
            "two parameters: {}",
            signature(&d)
        );
    }
    // The vectorised twin on x86-64: SIMD loop plus scalar remainder, shown as
    // named packed operations, nothing dropped to __asm.
    let img = image("q_x86_O2");
    let d = dec(&img, "sum_pts_vec");
    assert!(loops(&d.text) >= 2 && no_goto(&d), "{}", d.text);
    assert!(
        d.text.contains("pmuludq(") && d.text.contains("__m128"),
        "{}",
        d.text
    );
    assert_eq!(d.stats.unlifted, 0);
}

#[test]
fn nested_loops_break_and_continue() {
    for fx in ["q_x86_O0", "q_rv_O0"] {
        let img = image(fx);
        let d = dec(&img, "nested");
        assert_eq!(loops(&d.text), 2, "{fx}\n{}", d.text);
        assert!(no_goto(&d) && body(&d).contains(" * "), "{fx}\n{}", d.text);
        // The inner loop is nested in the outer one: deeper indentation.
        let ind: Vec<usize> = d
            .text
            .lines()
            .filter(|l| {
                l.trim_start().starts_with("for (") || l.trim_start().starts_with("while (")
            })
            .map(|l| l.len() - l.trim_start().len())
            .collect();
        assert!(ind.len() == 2 && ind[1] > ind[0], "{fx}\n{}", d.text);
        let d = dec(&img, "find_first");
        assert_eq!(loops(&d.text), 1, "{fx}\n{}", d.text);
        assert!(no_goto(&d) && d.text.contains("break;"), "{fx}\n{}", d.text);
    }
    for fx in ["q_x86_O2", "q_rv_O2"] {
        let img = image(fx);
        let d = dec(&img, "nested");
        assert!(loops(&d.text) >= 1 && no_goto(&d), "{fx}\n{}", d.text);
        let d = dec(&img, "find_first");
        assert!(loops(&d.text) == 1 && no_goto(&d), "{fx}\n{}", d.text);
        assert!(
            count(&d.text, "return") >= 2,
            "{fx}: early exit from the loop\n{}",
            d.text
        );
    }
}

#[test]
fn switches() {
    for fx in ALL {
        let img = image(fx);
        let d = dec(&img, "dense_switch");
        // The jump table is resolved: all six cases and the default are there.
        assert!(
            d.text.contains("switch ("),
            "{fx}: {:?}\n{}",
            d.warnings,
            d.text
        );
        for k in 0..6 {
            assert!(
                d.text.contains(&format!("case {k}:")),
                "{fx}: case {k}\n{}",
                d.text
            );
        }
        assert!(
            d.text.contains("default:") && no_goto(&d),
            "{fx}\n{}",
            d.text
        );
        for s in ["\"zero\"", "\"one\"", "\"three\"", "\"five\""] {
            assert!(
                d.text.contains(&format!("puts({s})")),
                "{fx}: {s}\n{}",
                d.text
            );
        }
        assert_eq!(count(&d.text, "g_counter"), 2, "{fx}\n{}", d.text);
        assert!(
            !d.warnings.iter().any(|w| w.contains("jump table")),
            "{fx}: {:?}",
            d.warnings
        );
        // The CFG agrees: one block fans out to the six case blocks.
        let f = img.func("dense_switch").expect("function");
        let blocks = control_flow(img.arch, img.code(f), f.addr, &img);
        assert!(
            blocks.iter().any(|b| b.succs.len() >= 6),
            "{fx}: no switch block in {blocks:?}"
        );
        // Sparse switch: a comparison tree, every case value and result present.
        let d = dec(&img, "sparse_switch");
        assert!(no_goto(&d), "{fx}\n{}", d.text);
        for v in ["10000", "100", "-7", "40", "30", "20", "10", "-1"] {
            assert!(d.text.contains(v), "{fx}: {v}\n{}", d.text);
        }
    }
}

#[test]
fn pointers_structs_and_arrays_without_types() {
    for fx in ALL {
        let img = image(fx);
        let d = dec(&img, "list_sum");
        assert!(loops(&d.text) == 1 && no_goto(&d), "{fx}\n{}", d.text);
        assert!(
            d.text.contains("+ 16)") && d.text.contains("+ 8)"),
            "{fx}: field offsets\n{}",
            d.text
        );
        let d = dec(&img, "set_pt");
        assert!(
            d.text.contains("*(int *)arg0 = arg1;")
                && d.text.contains("*(int *)(arg0 + 4) = arg2;"),
            "{fx}\n{}",
            d.text
        );
        let d = dec(&img, "index64");
        assert_eq!(count(&d.text, "*(long *)"), 2, "{fx}\n{}", d.text);
        assert!(d.text.contains("+ 8)"), "{fx}\n{}", d.text);
    }
    // A local array at -O0: indexed element accesses and two loops.
    let d = dec(&image("q_x86_O0"), "local_array");
    assert!(
        loops(&d.text) == 2 && d.text.contains("var_38[") && d.text.contains("atoi(\"12\")"),
        "{}",
        d.text
    );
    let d = dec(&image("q_rv_O0"), "local_array");
    assert!(
        loops(&d.text) == 2 && d.text.contains("var_34[") && d.text.contains("atoi(\"12\")"),
        "{}",
        d.text
    );
}

#[test]
fn calls_and_recursion() {
    for fx in ALL {
        let img = image(fx);
        let d = dec(&img, "fib");
        assert!(
            count(&d.text, "fib(") >= 2,
            "{fx}: recursive call\n{}",
            d.text
        );
        assert!(no_goto(&d), "{fx}\n{}", d.text);
        let d = dec(&img, "fact");
        assert!(
            count(&d.text, "fact(") >= 2 || loops(&d.text) >= 1,
            "{fx}: recursion or its loop\n{}",
            d.text
        );
        let d = dec(&img, "many_args");
        assert_eq!(
            count(signature(&d), ","),
            5,
            "six parameters: {}",
            signature(&d)
        );
        let d = dec(&img, "call_many");
        assert!(
            d.text.contains("many_args(1, arg0, 3, arg0, 5, arg0)"),
            "{fx}\n{}",
            d.text
        );
        assert!(
            d.text.contains("printf(\"r=%d x=%d\\n\", "),
            "{fx}\n{}",
            d.text
        );
        assert!(d.text.contains("+ 1"), "{fx}\n{}", d.text);
        let d = dec(&img, "hello");
        assert!(
            d.text
                .contains("printf(\"hello %s from %s\\n\", arg0, g_name)"),
            "{fx}\n{}",
            d.text
        );
        assert!(d.text.contains("puts(\"done\")"), "{fx}\n{}", d.text);
    }
    // At -O0 the first call's result is dropped, the second one's is kept.
    for fx in ["q_x86_O0", "q_rv_O0"] {
        let d = dec(&image(fx), "call_many");
        assert!(
            d.text.lines().any(|l| l
                .trim_start()
                .starts_with("many_args(arg0, 1, 2, 3, 4, 5);")),
            "{fx}\n{}",
            d.text
        );
        assert!(
            d.text.contains("= many_args(1, arg0, 3, arg0, 5, arg0);"),
            "{fx}\n{}",
            d.text
        );
    }
}

#[test]
fn globals() {
    for fx in ALL {
        let d = dec(&image(fx), "bump");
        assert!(
            count(&d.text, "g_counter") >= 2 && d.text.contains("g_table[3] = "),
            "{fx}\n{}",
            d.text
        );
        assert!(loops(&d.text) == 0 && no_goto(&d), "{fx}\n{}", d.text);
    }
}

#[test]
fn signed_and_unsigned_compares() {
    for fx in ALL {
        let img = image(fx);
        let s = dec(&img, "cmp_signed");
        let u = dec(&img, "cmp_unsigned");
        assert!(
            s.text.contains("arg0 < arg1") && u.text.contains("arg0 < arg1"),
            "{fx}\n{}\n{}",
            s.text,
            u.text
        );
        assert!(
            !s.text.contains("unsigned"),
            "{fx}: signed compare must not be unsigned\n{}",
            s.text
        );
        assert!(
            u.text.contains("unsigned"),
            "{fx}: unsigned compare must say so\n{}",
            u.text
        );
        let d = dec(&img, "in_range");
        assert!(
            d.text.contains("unsigned long arg0")
                && d.text.contains("arg2")
                && d.text.contains("arg1"),
            "{fx}\n{}",
            d.text
        );
        assert!(
            !d.text.contains("(long)arg0 <"),
            "{fx}: the range test is unsigned\n{}",
            d.text
        );
    }
}

#[test]
fn widths_and_extensions() {
    for fx in ALL {
        let img = image(fx);
        // (long)a + b with int a and unsigned b: one side widened signed, one unsigned.
        let d = dec(&img, "widen");
        assert!(
            signature(&d).starts_with("long widen("),
            "{fx}: {}",
            signature(&d)
        );
        assert!(d.text.contains("unsigned int arg1"), "{fx}\n{}", d.text);
        // (int)a * 2 on a long argument computes in 32 bits.
        let d = dec(&img, "narrow");
        assert!(
            signature(&d).starts_with("int narrow("),
            "{fx}: {}",
            signature(&d)
        );
    }
    // No 64-bit noise where everything is int.
    let d = dec(&image("q_x86_O2"), "arith");
    assert!(
        !d.text.contains("long") && !d.text.contains("(int)"),
        "{}",
        d.text
    );
}

#[test]
fn doubles() {
    for fx in ALL {
        let img = image(fx);
        let d = dec(&img, "scale");
        assert!(
            signature(&d).starts_with("double scale(double farg0, double farg1)"),
            "{fx}: {}",
            signature(&d)
        );
        assert!(
            d.text.contains("1.5")
                && (d.text.contains("farg0 * farg1") || d.text.contains("fma(farg0, farg1")),
            "{fx}\n{}",
            d.text
        );
        let d = dec(&img, "avg");
        assert!(
            signature(&d).starts_with("double avg("),
            "{fx}: {}",
            signature(&d)
        );
        assert!(
            loops(&d.text) >= 1 && d.text.contains(" / (double)") && d.text.contains("0.0"),
            "{fx}\n{}",
            d.text
        );
        let d = dec(&img, "fcmp");
        assert!(
            d.text.contains("farg0 < farg1") && d.text.contains("farg1 < farg0"),
            "{fx}\n{}",
            d.text
        );
    }
}

#[test]
fn short_circuit_conditions() {
    for fx in ["q_x86_O0", "q_rv_O0"] {
        let d = dec(&image(fx), "logic");
        assert!(d.text.contains("arg0 > 0 && arg1 > 0"), "{fx}\n{}", d.text);
        assert!(
            d.text.contains("arg0 < -5 || arg2 == 7"),
            "{fx}\n{}",
            d.text
        );
        assert!(no_goto(&d), "{fx}\n{}", d.text);
    }
}

#[test]
fn string_loop_and_library_tail_call() {
    for fx in ["q_x86_O0", "q_rv_O0"] {
        let d = dec(&image(fx), "my_strlen");
        assert!(
            loops(&d.text) == 1 && d.text.contains("- arg0"),
            "{fx}\n{}",
            d.text
        );
    }
    // At -O2 the loop is recognised by the compiler and becomes a tail call.
    for fx in ["q_x86_O2", "q_rv_O2"] {
        let d = dec(&image(fx), "my_strlen");
        assert!(d.text.contains("return strlen(arg0);"), "{fx}\n{}", d.text);
    }
}

#[test]
fn comments_follow_options() {
    let mut img = image("q_x86_O2");
    let f = img.func("bump").expect("bump");
    let (addr, size) = (f.addr, f.size);
    for a in addr..addr + size {
        img.lines.insert(a, 100 + (a - addr) as u32);
    }
    let code = img.code(img.func("bump").expect("bump")).to_vec();
    let plain = decompile(
        img.arch,
        &code,
        addr,
        None,
        &TypeTable::default(),
        &img,
        &Options::default(),
    );
    assert!(!plain.text.contains("//"), "{}", plain.text);
    let opts = Options {
        show_addrs: true,
        show_lines: true,
        ..Options::default()
    };
    let d = decompile(
        img.arch,
        &code,
        addr,
        None,
        &TypeTable::default(),
        &img,
        &opts,
    );
    let first = d
        .lines
        .iter()
        .find(|m| m.line > 0)
        .expect("a mapped body line");
    let a = first.addrs[0];
    let want = format!("  // {a:#x} L{}", 100 + (a - addr));
    assert!(
        d.text
            .lines()
            .nth(first.line as usize)
            .expect("line")
            .ends_with(&want),
        "expected `{want}` in\n{}",
        d.text
    );
    // Comments are the only difference, and every commented line is in the map.
    let strip = |t: &str| {
        t.lines()
            .map(|l| l.split("  //").next().unwrap_or("").to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(strip(&d.text), strip(&plain.text));
    for (k, l) in d.text.lines().enumerate() {
        if l.contains("  // 0x") {
            assert!(
                d.lines.iter().any(|m| m.line == k as u32),
                "line {k} has a comment but no map entry"
            );
        }
    }
    // max_insns: the result degrades to a listing with a warning.
    let small = Options {
        max_insns: 3,
        ..Options::default()
    };
    let d = decompile(
        img.arch,
        &code,
        addr,
        None,
        &TypeTable::default(),
        &img,
        &small,
    );
    assert!(
        d.warnings.iter().any(|w| w.contains("not decompiled")) && d.text.contains("ret"),
        "{}",
        d.text
    );
}

// ------------------------------------------------------------------ with debug info

#[test]
fn debug_info_names_types_and_fields() {
    let ty = types();
    for (fx, name) in WITH_INFO {
        let img = image(fx);
        let info = debug_info(fx, name, &ty);
        let d = dec_with(&img, name, &info, &ty.t);
        check_invariants(&img, name, &d);
        assert!(
            !d.text.contains("arg0") && !d.text.contains("arg1"),
            "{fx} {name}: synthesized parameter names\n{}",
            d.text
        );
        assert!(
            no_goto(&d) && d.warnings.is_empty(),
            "{fx} {name}: {:?}\n{}",
            d.warnings,
            d.text
        );
        match name {
            "sum_pts" => {
                assert_eq!(
                    signature(&d),
                    "int sum_pts(const struct pt *p, int n)",
                    "{fx}"
                );
                assert_eq!(loops(&d.text), 1, "{fx}\n{}", d.text);
                assert!(d.text.contains("int s = 0;"), "{fx}\n{}", d.text);
                if fx != "q_rv_O2" {
                    // (RISC-V -O2 walks a pointer instead of indexing.)
                    assert!(
                        d.text.contains("p[i].x") && d.text.contains("p[i].y"),
                        "{fx}\n{}",
                        d.text
                    );
                } else {
                    assert!(d.text.contains("&p->y"), "{fx}\n{}", d.text);
                }
            }
            "list_sum" => {
                assert_eq!(signature(&d), "long list_sum(const struct node *n)", "{fx}");
                assert!(
                    d.text.contains("n->tag")
                        && d.text.contains("s += n->val;")
                        && d.text.contains("n = n->next;"),
                    "{fx}\n{}",
                    d.text
                );
                assert!(d.text.contains("NULL"), "{fx}: pointer tests\n{}", d.text);
            }
            "set_pt" => {
                assert_eq!(
                    signature(&d),
                    "void set_pt(struct pt *p, int x, int y)",
                    "{fx}"
                );
                assert!(
                    d.text.contains("p->x = x;") && d.text.contains("p->y = y;"),
                    "{fx}\n{}",
                    d.text
                );
                assert!(
                    !d.text.contains("return"),
                    "{fx}: void function\n{}",
                    d.text
                );
            }
            "dense_switch" => {
                assert_eq!(signature(&d), "int dense_switch(int k, int v)", "{fx}");
                assert!(
                    d.text.contains("switch (")
                        && d.text.contains("v + 1")
                        && d.text.contains("-v"),
                    "{fx}\n{}",
                    d.text
                );
            }
            "local_array" => {
                assert_eq!(signature(&d), "int local_array(int n)", "{fx}");
                assert!(
                    d.text.contains("int a[8];") && d.text.contains("a[i] = i * n;"),
                    "{fx}\n{}",
                    d.text
                );
                assert!(d.text.contains("s += "), "{fx}\n{}", d.text);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn location_list_ranges_are_honoured() {
    let ty = types();
    // x86-64 -O2 sum_pts: `n` moves from rsi to rcx, `i` lives in rdx only inside
    // the loop, `s` in rax only there.
    let img = image("q_x86_O2");
    let info = debug_info("q_x86_O2", "sum_pts", &ty);
    let d = dec_with(&img, "sum_pts", &info, &ty.t);
    let cond = d
        .text
        .lines()
        .find(|l| l.contains("while ("))
        .expect("loop condition");
    assert!(
        cond.contains('n') && cond.contains('i'),
        "the copy of n in rcx keeps its name: {cond}"
    );
    // The same register outside the variable's range must not get its name.
    let mut wrong = info.clone();
    wrong.locals[1] = var("zzz", ty.int, &[(Some((0x9000, 0x9010)), Place::Reg(1))]);
    let d2 = dec_with(&img, "sum_pts", &wrong, &ty.t);
    assert!(!d2.text.contains("zzz"), "{}", d2.text);
    let mut right = info.clone();
    right.locals[1] = var("zzz", ty.int, &[(Some((0x121e, 0x1232)), Place::Reg(1))]);
    let d3 = dec_with(&img, "sum_pts", &right, &ty.t);
    assert!(d3.text.contains("zzz++"), "{}", d3.text);

    // RV64 -O2 dense_switch: `v` arrives in a1 and is kept in s0 across the calls.
    let img = image("q_rv_O2");
    let info = debug_info("q_rv_O2", "dense_switch", &ty);
    let d = dec_with(&img, "dense_switch", &info, &ty.t);
    assert!(
        d.text.contains("v ^ 5") && d.text.contains("g_counter += v;"),
        "{}",
        d.text
    );
    let mut wrong = info.clone();
    wrong.params[1] = var("v", ty.int, &[(Some((0x7ce, 0x7da)), Place::Reg(11))]);
    // Without the s0 range the parameter itself is still `v` (it is bound by the ABI).
    let d2 = dec_with(&img, "dense_switch", &wrong, &ty.t);
    assert!(d2.text.contains("v ^ 5"), "{}", d2.text);

    // RV64 -O2 list_sum: `s` is in a1 from 0x8aa on, `n` in a0 with a gap.
    let info = debug_info("q_rv_O2", "list_sum", &ty);
    let d = dec_with(&img, "list_sum", &info, &ty.t);
    assert!(
        d.text.contains("s += n->val;") && d.text.contains("return s;"),
        "{}",
        d.text
    );
}

#[test]
fn signatures_from_context_drive_call_arguments() {
    // With a prototype for the callee, the call shows exactly its arguments, and a
    // void result is not assigned.
    let ty = types();
    let mut img = image("q_x86_O2");
    let callee = img.func("set_pt").expect("set_pt").addr;
    img.sigs.insert(
        callee,
        Signature {
            name: "set_pt".into(),
            ret: Some(ty.void),
            params: vec![
                ("p".into(), Some(ty.pt_ptr)),
                ("x".into(), Some(ty.int)),
                ("y".into(), Some(ty.int)),
            ],
            variadic: false,
        },
    );
    let strlen_like = img.func("early_ret").expect("early_ret").addr;
    img.sigs.insert(
        strlen_like,
        Signature {
            name: "early_ret".into(),
            ret: Some(ty.int),
            params: vec![("s".into(), Some(ty.cchar_ptr)), ("n".into(), Some(ty.int))],
            variadic: false,
        },
    );
    let f = img.func("main").expect("main");
    let d = decompile(
        img.arch,
        img.code(f),
        f.addr,
        None,
        &ty.t,
        &img,
        &Options::default(),
    );
    let call = d
        .text
        .lines()
        .find(|l| l.contains("set_pt("))
        .expect("call to set_pt");
    assert!(
        call.trim_start().starts_with("set_pt(&") && count(call, ",") == 2,
        "{call}"
    );
    let call = d
        .text
        .lines()
        .find(|l| l.contains("early_ret("))
        .expect("call to early_ret");
    assert_eq!(count(call, ","), 1, "{call}");
    assert!(
        call.contains("= early_ret("),
        "the int result is used: {call}"
    );
}

// ------------------------------------------------------------------ golden snapshots

#[test]
fn golden_snapshots() {
    let ty = types();
    for (fx, name) in [
        ("q_x86_O2", "sum_pts"),
        ("q_x86_O0", "sum_pts"),
        ("q_x86_O2", "list_sum"),
        ("q_x86_O2", "set_pt"),
        ("q_x86_O0", "local_array"),
        ("q_rv_O0", "sum_pts"),
        ("q_rv_O2", "list_sum"),
        ("q_rv_O2", "dense_switch"),
    ] {
        let d = dec_with(&image(fx), name, &debug_info(fx, name, &ty), &ty.t);
        golden(&format!("{fx}.{name}.dbg"), &d.text);
    }
    for (fx, name) in [
        ("q_x86_O2", "arith"),
        ("q_x86_O2", "classify"),
        ("q_x86_O2", "dense_switch"),
        ("q_x86_O0", "logic"),
        ("q_rv_O2", "arith"),
        ("q_rv_O2", "sum_pts"),
        ("q_rv_O0", "nested"),
        ("q_rv_O0", "logic"),
    ] {
        let d = dec(&image(fx), name);
        golden(&format!("{fx}.{name}"), &d.text);
    }
}
