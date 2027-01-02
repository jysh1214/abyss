//! The checks against the sources in `tests/static`: every line marked `expect: RULE`
//! has a finding of that rule, and nothing else in those files has one.
//!
//! The bodies in `tests/data` are what the compiler plugin writes for those sources
//! (`tests/static/export.sh` makes them), so these tests need no compiler. The
//! end-to-end test does the same comparison through a real build.

use abyss_check::{check_file, check_text, read_findings, write_findings, Checked, Finding, Note};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const SOURCES: [&str; 4] = ["defects.c", "clean.c", "defects.cc", "clean.cc"];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn source(name: &str) -> String {
    let path = repository().join("tests/static").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn bodies(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(format!("{name}.jsonl"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}; tests/static/export.sh writes it", path.display()))
}

/// The findings a source asks for: `(line, rule)` for every `expect: RULE ...` at the
/// end of a line.
fn expected(text: &str) -> BTreeSet<(u32, String)> {
    let mut out = BTreeSet::new();
    for (number, line) in text.lines().enumerate() {
        let Some((_, rules)) = line.rsplit_once("// expect: ") else { continue };
        for rule in rules.split_whitespace() {
            out.insert((number as u32 + 1, format!("abyss.{rule}")));
        }
    }
    out
}

fn found(checked: &Checked) -> BTreeSet<(u32, String)> {
    checked.findings.iter().map(|f| (f.line, f.rule.clone())).collect()
}

#[test]
fn every_expected_finding_and_no_other() {
    for name in SOURCES {
        let checked = check_text(&bodies(name));
        assert!(checked.problems.is_empty(), "{name}: {:?}", checked.problems);
        assert!(checked.functions > 20, "{name}: only {} functions were read", checked.functions);
        let (want, got) = (expected(&source(name)), found(&checked));
        let missing: Vec<_> = want.difference(&got).collect();
        let extra: Vec<_> = got.difference(&want).collect();
        assert!(missing.is_empty() && extra.is_empty(), "{name}: not reported {missing:?}, reported without cause {extra:?}");
    }
}

#[test]
fn the_sources_ask_for_every_rule() {
    let mut asked = BTreeSet::new();
    for name in SOURCES {
        asked.extend(expected(&source(name)).into_iter().map(|(_, rule)| rule));
    }
    let rules: Vec<&str> = asked.iter().map(String::as_str).collect();
    assert_eq!(
        rules,
        [
            "abyss.alloc-unchecked",
            "abyss.array-index",
            "abyss.buffer-size",
            "abyss.condition-known",
            "abyss.container-index",
            "abyss.conversion-loss",
            "abyss.duplicate-branch",
            "abyss.duplicate-condition",
            "abyss.int-overflow",
            "abyss.iterator-invalid",
            "abyss.member-uninit",
            "abyss.null-test-after-use",
            "abyss.realloc-lost",
            "abyss.same-operands",
            "abyss.scanf-width",
            "abyss.unsigned-compare",
        ]
    );
    assert!(expected(&source("clean.c")).is_empty() && expected(&source("clean.cc")).is_empty());
}

#[test]
fn a_finding_says_where_and_why() {
    let checked = check_text(&bodies("defects.c"));
    let of = |function: &str| -> &Finding {
        checked.findings.iter().find(|f| f.function == function).unwrap_or_else(|| panic!("no finding in {function}"))
    };
    let loop_ = of("index_loop");
    assert_eq!(loop_.file, "tests/static/defects.c");
    assert_eq!((loop_.rule.as_str(), loop_.severity.as_str()), ("abyss.array-index", "warning"));
    assert_eq!(loop_.message, "the index reaches 10, outside 'a', which has 10 elements");
    assert_eq!(loop_.notes, [Note { line: loop_.line, text: "'i' goes from 0 to 10 in this loop".into() }]);
    assert!(loop_.col > 0);

    let heap = of("size_heap");
    assert_eq!(heap.message, "'p[5]' is 4 bytes at offset 20, outside the 10 bytes from malloc");
    assert_eq!(heap.notes[0].text, "malloc is asked for 10 bytes here");

    assert_eq!(of("overflow_add").message, "2147483647 + 1 ('most + 1') is 2147483648, which does not fit in 'int': its range ends at 2147483647");
    assert_eq!(of("unsigned_member").message, "'b->size < 0' is never true: 'b->size' is unsigned");
    assert_eq!(of("twice_in_chain").message, "'a == 1' is on both sides of '||'");
    assert_eq!(of("known_nested_never").message, "'10 < a' is never true here: the condition before it leaves 'a' at most 4");
    assert_eq!(of("lost_after_sum").message, "128 ('most + 1') does not fit in 'char', which it is converted to here: it becomes -128");
    // A pointer that a loop moves: where it started, and the loop that moves it.
    let walk = of("size_walk");
    assert_eq!(walk.message, "the access through 'p' is 4 bytes at offset 20, outside 'a', which is 20 bytes");
    assert_eq!(walk.notes[0].text, "'p' moves on every pass of this loop");
    // What is doubtful and not a defect is a note.
    assert_eq!(of("unchecked_index").severity, "note");
    assert_eq!(of("twice_branch").severity, "note");
    assert_eq!(of("late_test").severity, "warning");
    assert_eq!((of("lost_in_char").severity.as_str(), of("lost_high_bits").severity.as_str()), ("warning", "note"));
}

#[test]
fn what_cannot_be_read_is_a_problem_and_not_a_failure() {
    let good = bodies("defects.c");
    let first = good.lines().next().unwrap();
    let text = format!("{first}\nnot json at all\n{{\"k\":\"body\",\"name\":\"broken\",\"tree\":[\"B\"],\"decls\":[],\"types\":[]}}\n{{\"k\":\"fn\",\"name\":\"other\"}}\n");
    let checked = check_text(&text);
    assert_eq!(checked.functions, 1);
    assert_eq!(checked.findings.len(), 1);
    assert_eq!(checked.problems.len(), 2, "{:?}", checked.problems);
    assert!(checked.problems[1].starts_with("broken: "), "{:?}", checked.problems);
}

#[test]
fn findings_survive_the_file_they_are_kept_in() {
    let dir = std::env::temp_dir().join(format!("abyss-check-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("unit.check.jsonl");
    let mut checked = check_text(&bodies("defects.cc"));
    checked.problems.push("one: that was not read".into());
    write_findings(&path, &checked).unwrap();
    let back = read_findings(&path).unwrap();
    assert_eq!(back.findings, checked.findings);
    assert_eq!((back.functions, &back.problems), (checked.functions, &checked.problems));

    // A file without its last record was not written to the end.
    let text = std::fs::read_to_string(&path).unwrap();
    let cut: String = text.lines().take(3).map(|line| format!("{line}\n")).collect();
    std::fs::write(&path, cut).unwrap();
    assert!(read_findings(&path).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn code_nested_as_deep_as_the_plugin_writes_it_is_checked() {
    // if (x) { if (x) { ... a[10] = 1; ... } }, a few hundred deep: more than the JSON
    // reader allows by default, and deep enough to need the stack `check_file` sets up.
    let depth = 450;
    let mut tree = String::from(r#"["b",9,3,1,"=",["x",9,1,1,["t",9,1,2,"ArrayToPointerDecay",0,["r",9,1,0,0]],["i",9,3,1,10]],["i",9,9,1,1]]"#);
    for _ in 0..depth {
        tree = format!(r#"["I",2,1,["t",2,5,1,"LValueToRValue",0,["r",2,5,1,1]],["B",2,8,[{tree}]],null]"#);
    }
    let record = format!(
        r#"{{"k":"body","name":"deep","display":"deep","file":"deep.c","line":1,"col":1,"tmpl":false,"ptr":64,"tree":["B",1,1,[{tree}]],"decls":[["a","l",0,0,null],["x","p",1,0,null]],"types":[["a",1,10],["i",32,1],["p",1]]}}"#
    );
    let dir = std::env::temp_dir().join(format!("abyss-check-deep-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("deep.bodies.jsonl");
    std::fs::write(&path, record + "\n").unwrap();
    let checked = check_file(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(checked.problems.is_empty(), "{:?}", checked.problems);
    assert_eq!(found(&checked), BTreeSet::from([(9, "abyss.array-index".to_string())]));
}
