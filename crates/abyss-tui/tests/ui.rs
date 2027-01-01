//! End-to-end tests through `dump`: a key script in, the final frame out, against a small
//! hand-made report (see `common`). Nothing here needs a compiler or a real terminal.

mod common;

use abyss_tui::{dump, App, Key, TuiOptions};
use common::Fixture;

fn show(fx: &Fixture, keys: &str, width: u16, height: u16) -> String {
    dump(&fx.project, &TuiOptions::default(), keys, width, height).unwrap()
}

fn show_variant(fx: &Fixture, variant: &str, keys: &str) -> String {
    let opts = TuiOptions { variant: Some(variant.to_string()), ..TuiOptions::default() };
    dump(&fx.project, &opts, keys, 120, 40).unwrap()
}

/// The row of the frame that contains `needle`.
fn line_with<'a>(frame: &'a str, needle: &str) -> &'a str {
    frame.lines().find(|l| l.contains(needle)).unwrap_or_else(|| panic!("no line with `{needle}` in:\n{frame}"))
}

/// The row under the cursor of a list or of the leftmost pane (it starts with `▸`).
fn cursor(frame: &str) -> &str {
    frame.lines().find(|l| l.starts_with('▸')).unwrap_or_else(|| panic!("no cursor row in:\n{frame}"))
}

/// The part of a source or disassembly row left of the text (samples, markers, number).
fn gutter(line: &str) -> &str {
    line.split('│').next().unwrap_or("")
}

fn row_of(frame: &str, needle: &str) -> usize {
    frame.lines().position(|l| l.contains(needle)).unwrap_or_else(|| panic!("no line with `{needle}` in:\n{frame}"))
}

#[track_caller]
fn assert_has(frame: &str, needles: &[&str]) {
    for n in needles {
        assert!(frame.contains(n), "expected `{n}` in:\n{frame}");
    }
}

#[track_caller]
fn assert_lacks(frame: &str, needles: &[&str]) {
    for n in needles {
        assert!(!frame.contains(n), "did not expect `{n}` in:\n{frame}");
    }
}

// ------------------------------------------------------------------------------- header

#[test]
fn header_names_project_revision_variant_and_binary() {
    let fx = common::project("header");
    let f = show(&fx, "", 120, 30);
    let header = f.lines().next().unwrap();
    assert_has(header, &["abyss", "@ r1", "variant plain 1/3 x86_64", "binary demo", "live"]);
    assert_has(&f, &["[1 Functions]", "2 Findings 2", "3 Runs 3", "4 Remarks", "5 Structs"]);
}

#[test]
fn cycling_the_variant_re_resolves_the_lists() {
    let fx = common::project("variant");
    let plain = show(&fx, "", 120, 30);
    assert_has(line_with(&plain, "add2"), &["0x400078"]);
    let asan = show(&fx, "v", 120, 30);
    assert_has(&asan, &["variant asan 2/3", "variant asan"]);
    assert_has(line_with(&asan, "add2"), &["0x1000"]);
    // Backwards from plain wraps to the last variant, which has no binary.
    let lto = show(&fx, "V", 120, 30);
    assert_has(&lto, &["variant lto 3/3", "none indexed", "has no indexed binary"]);
}

// ---------------------------------------------------------------------------- functions

#[test]
fn functions_view_lists_user_functions_with_their_numbers() {
    let fx = common::project("functions");
    let f = show(&fx, "", 120, 30);
    assert_has(&f, &["Functions · user code · sort hot", "function", "size", "frame", "location", "cx", "find", "miss", "hot%"]);
    let add2 = line_with(&f, "add2");
    assert_has(add2, &["▸", "vec.c:3", "70.0", "16"]);
    let dot = line_with(&f, "vec_dot ");
    assert_has(dot, &["vec.c:10", "30.0"]);
    assert_lacks(&f, &["memcpy"]);
    // Hottest first.
    assert!(row_of(&f, "add2") < row_of(&f, "vec_dot "));
}

#[test]
fn library_code_toggle_shows_functions_without_source() {
    let fx = common::project("allcode");
    let f = show(&fx, "a", 120, 30);
    assert_has(&f, &["all code", "memcpy", "1/3"]);
    assert_lacks(&show(&fx, "a a", 120, 30), &["memcpy"]);
}

#[test]
fn filtering_and_sorting_change_the_function_list() {
    let fx = common::project("filter");
    let typing = show(&fx, "/ text:dot", 120, 30);
    assert_has(&typing, &["filter \"dot\"", "/dot", "vec_dot", "1/1"]);
    assert_lacks(&typing, &["add2"]);
    let kept = show(&fx, "/ text:dot enter", 120, 30);
    assert_has(&kept, &["filter \"dot\"", "Enter open  / filter"]);
    let cancelled = show(&fx, "/ text:dot esc", 120, 30);
    assert_has(&cancelled, &["add2", "2/2"]);
    assert_lacks(&cancelled, &["filter \"dot\""]);
    let cleared = show(&fx, "/ text:dot enter esc", 120, 30);
    assert_has(&cleared, &["add2", "filter cleared"]);
    let nothing = show(&fx, "/ text:zzz enter", 120, 30);
    assert_has(&nothing, &["no functions match \"zzz\"", "0/0"]);

    // hot -> size: vec_dot (64 bytes) is larger than add2 (10 bytes).
    let by_size = show(&fx, "s", 120, 30);
    assert_has(&by_size, &["sort size", "size▾"]);
    assert!(row_of(&by_size, "vec_dot ") < row_of(&by_size, "add2"));
    let by_name = show(&fx, "s s", 120, 30);
    assert_has(&by_name, &["sort name", "function▾"]);
    assert!(row_of(&by_name, "add2") < row_of(&by_name, "vec_dot "));
    // S goes back one key.
    assert_has(&show(&fx, "s s S", 120, 30), &["sort size"]);
}

// ----------------------------------------------------------------------------- findings

#[test]
fn findings_view_lists_findings_of_every_variant() {
    let fx = common::project("findings");
    let f = show(&fx, "2", 120, 30);
    assert_has(&f, &["[2 Findings 2]", "Findings · all facets", "1/2"]);
    // Errors first, whatever variant reported them.
    let uaf = line_with(&f, "heap-use-after-free");
    assert_has(uaf, &["▸", "err", "asan", "vec_dot", "vec.c:14"]);
    let null = line_with(&f, "core.NullDereference");
    assert_has(null, &["warn", "static", "add2", "vec.c:5"]);
    assert!(row_of(&f, "heap-use-after-free") < row_of(&f, "core.NullDereference"));
}

#[test]
fn facet_and_text_filters_narrow_the_findings() {
    let fx = common::project("facets");
    let asan = show(&fx, "2 f", 120, 30);
    assert_has(&asan, &["facet asan", "heap-use-after-free", "1/1"]);
    assert_lacks(&asan, &["core.NullDereference"]);
    let stat = show(&fx, "2 f f", 120, 30);
    assert_has(&stat, &["facet static", "core.NullDereference"]);
    assert_lacks(&stat, &["heap-use-after-free"]);
    // Back to all facets; the selection stays on the finding it was on.
    let all = show(&fx, "2 f f f", 120, 30);
    assert_has(&all, &["all facets", "2/2", "heap-use-after-free"]);
    assert_has(cursor(&all), &["core.NullDereference"]);
    assert_has(&show(&fx, "2 F", 120, 30), &["facet static"]);
    let typed = show(&fx, "2 / text:NULLderef enter", 120, 30);
    assert_has(&typed, &["filter \"NULLderef\"", "core.NullDereference", "1/1"]);
    assert_lacks(&typed, &["heap-use-after-free"]);
}

#[test]
fn opening_a_finding_shows_its_stacks_by_role() {
    let fx = common::project("stacks");
    let f = show(&fx, "2 enter", 120, 50);
    assert_has(
        &f,
        &[
            "Finding 2",
            "finding 2  error  asan  heap-use-after-free",
            "vec_dot vec.c:14:16",
            "heap-use-after-free on address 0x602000000010",
            "── report",
            "READ of size 8 at 0x602000000010 thread T0",
            "! access: where the bad access happened (3 frames)",
            "- freed: where the memory was freed (1 frame)",
            "+ allocated: where the memory was allocated (1 frame)",
            "= locals: local variables at the report (2 values)",
        ],
    );
    // Each role marks its frames with its own character.
    assert_has(line_with(&f, "#0  vec_dot"), &["!", "vec.c:14"]);
    assert_has(line_with(&f, "__libc_start_main"), &["!", "#2", "/usr/lib/libc.so.6", "0x7fff0000"]);
    assert_has(line_with(&f, "vec_free_all"), &[" - ", "vec.c:7"]);
    assert_has(line_with(&f, "vec_init_all"), &[" + ", "vec.c:5"]);
    assert_has(line_with(&f, "i = 3"), &[" = "]);
    assert_has(&f, &["sum = <optimized out>"]);
    // Roles appear in the order they were reported.
    assert!(row_of(&f, "! access") < row_of(&f, "- freed"));
    assert!(row_of(&f, "- freed") < row_of(&f, "+ allocated"));

    let path = show(&fx, "2 down enter", 120, 40);
    assert_has(&path, &["finding 1  warning  static  core.NullDereference", "> path: analyzer path, in order (2 steps)"]);
    assert_has(line_with(&path, "Assuming 'i' is < field 'len'"), &[" > ", "#0", "vec_dot", "vec.c:12"]);
    assert_has(&path, &["Dereference of null pointer"]);
}

#[test]
fn a_frame_jumps_to_its_source_line() {
    let fx = common::project("jump");
    // Finding 2, first frame of the access stack: vec_dot at vec.c:14.
    let doc = show(&fx, "2 enter", 120, 50);
    let header_rows = 3; // header, tabs, title
    let row = row_of(&doc, "#0  vec_dot") - header_rows;
    let keys = format!("2 enter {} enter", "down ".repeat(row));
    let f = show(&fx, &keys, 120, 40);
    assert_has(&f, &["› Finding 2 › vec_dot", "Source vec.c:10-16", "[s Source]"]);
    // The cursor is on the frame's line, which carries the finding's marker.
    assert_has(cursor(&f), &["!", "14 │", "sum += a->data[i] * b->data[i];"]);
    assert_has(&f, &["finding 2  asan heap-use-after-free"]);
    // Esc goes back to the finding, then to the list.
    assert_has(&show(&fx, &format!("{keys} esc"), 120, 40), &["━━ Finding 2"]);
    assert_has(&show(&fx, &format!("{keys} esc esc"), 120, 40), &["Findings · all facets"]);

    // A frame in a function the binary does not have opens the file instead.
    let row = row_of(&doc, "vec_free_all") - header_rows;
    let f = show(&fx, &format!("2 enter {} enter", "down ".repeat(row)), 120, 40);
    assert_has(&f, &["› Finding 2 › vec.c", "Source vec.c"]);
    assert_has(cursor(&f), &["7 │", "return sum;"]);

    // A frame with no source at all says so and stays put.
    let row = row_of(&doc, "__libc_start_main") - header_rows;
    let f = show(&fx, &format!("2 enter {} enter", "down ".repeat(row)), 120, 40);
    assert_has(&f, &["━━ Finding 2", "no source location recorded for __libc_start_main"]);
}

// --------------------------------------------------------------------------------- runs

#[test]
fn runs_view_and_run_detail() {
    let fx = common::project("runs");
    let list = show(&fx, "3", 120, 30);
    assert_has(&list, &["[3 Runs 3]", "Runs · all variants", "1/3"]);
    assert_has(line_with(&list, "perf"), &["▸", "3", "plain", "exited", "10", "demo dot 100"]);
    assert_has(line_with(&list, "sanitizer"), &["asan", "SIGABRT"]);
    // Only the current variant.
    let mine = show(&fx, "3 a", 120, 30);
    assert_has(&mine, &["Runs · variant plain", "1/2"]);
    assert_lacks(&mine, &["sanitizer"]);

    // Run 1: output, probes with their values as a table.
    let run1 = show(&fx, "3 end enter", 120, 50);
    assert_has(
        &run1,
        &[
            "run 1  gdb  exited  exit 0  42 ms",
            "variant  plain",
            "command  .abyss/variants/plain/build/demo dot 100",
            "stdout (tail)",
            "hello from run one",
            "probe 1 at vec.c:6: 2 hits",
            "hit  thread  sum  b",
            "probe 2 at nosuch.c:1: never hit",
            "the location was not reached",
            "findings  none from this run",
            "profile   no samples recorded",
            "modules loaded (1)",
        ],
    );
    assert_has(line_with(&run1, "<optimized out>"), &["2", "1", "41"]);

    // Run 2: the sanitizer run lists its finding, which opens.
    let run2 = show(&fx, "3 down enter", 120, 50);
    assert_has(&run2, &["run 2  gdb  sanitizer  SIGABRT", "stderr (tail)", "==1==ERROR: AddressSanitizer", "findings from this run (1)"]);
    let row = row_of(&run2, "heap-use-after-free") - 3;
    let opened = show(&fx, &format!("3 down enter {} enter", "down ".repeat(row)), 120, 50);
    assert_has(&opened, &["› Run 2 › Finding 2", "finding 2  error  asan"]);
}

#[test]
fn profile_run_shows_top_functions_and_the_inlined_toggle() {
    let fx = common::project("profile");
    let top = show(&fx, "3 enter", 120, 50);
    assert_has(&top, &["run 3  perf  exited", "profile: top functions by self time, 10 samples", "self_pct", "total_pct"]);
    assert_has(line_with(&top, " add2"), &["70.0", "█", "7"]);
    assert_has(line_with(&top, " vec_dot"), &["30.0", "3"]);
    assert!(row_of(&top, " add2") < row_of(&top, " vec_dot"));
    let inlined = show(&fx, "3 enter i", 120, 50);
    assert_has(&inlined, &["profile: self time by function as written (inlined code split out)", "where_it_runs"]);
    assert_lacks(&inlined, &["total_pct"]);
    assert_has(&show(&fx, "3 enter i i", 120, 50), &["total_pct"]);

    // A profile row opens the function, with that run's samples in the gutters.
    let row = row_of(&top, " add2") - 3;
    let keys = format!("3 enter {} enter", "down ".repeat(row));
    let f = show(&fx, &keys, 120, 40);
    assert_has(&f, &["› Run 3 › add2", "Source vec.c:3-8", "samples: profile run 3 (7 here)"]);
    // A later profile becomes the default everywhere else, but not for rows of run 3.
    let db = fx.db();
    db.conn
        .execute_batch(
            "INSERT INTO run(id, variant_id, binary_id, kind, argv, started_at, status) VALUES (4, 1, 1, 'perf', '[\"demo\"]', 5000, 'exited');
             INSERT INTO sample(run_id, stack_id, tid, count) VALUES (4, 1, 1, 90);",
        )
        .unwrap();
    drop(db);
    assert_has(&show(&fx, "enter", 120, 40), &["samples: profile run 4 (90 here)"]);
    let f = show(&fx, &format!("3 down enter {} enter", "down ".repeat(row)), 120, 40);
    assert_has(&f, &["› Run 3 › add2", "samples: profile run 3 (7 here)"]);
    // ] steps through the lines Enter can follow: the two profile rows here.
    let f = show(&fx, "3 down enter ] ] enter", 120, 40);
    assert_has(&f, &["› Run 3 › vec_dot"]);
    assert_has(&show(&fx, "3 down enter ] ] [ enter", 120, 40), &["› Run 3 › add2"]);
}

// ------------------------------------------------------------------- remarks and structs

#[test]
fn remarks_view_filters_by_kind() {
    let fx = common::project("remarks");
    let all = show(&fx, "4", 120, 30);
    assert_has(&all, &["[4 Remarks]", "Remarks · all kinds", "1/4", "loop not vectorized", "hoisting load"]);
    // Missed first.
    assert!(row_of(&all, "missed") < row_of(&all, "passed"));
    let missed = show(&fx, "4 f", 120, 30);
    assert_has(&missed, &["kind missed", "1/2", "loop-vectorize", "inline"]);
    assert_lacks(&missed, &["hoisting load", "cannot prove"]);
    assert_has(&show(&fx, "4 f f", 120, 30), &["kind passed", "1/1", "hoisting load"]);
    assert_has(&show(&fx, "4 f f f", 120, 30), &["kind analysis", "cannot prove"]);
    assert_has(&show(&fx, "4 F", 120, 30), &["kind analysis"]);
    assert_has(&show(&fx, "4 / text:hoist enter", 120, 30), &["filter \"hoist\"", "1/1"]);
    // Enter goes to the remark's source line inside its function.
    let f = show(&fx, "4 enter", 120, 40);
    assert_has(&f, &["› add2", "Source vec.c:3-8", "m missed  inline: foo will not be inlined into add2"]);
    assert_has(cursor(&f), &["m", "6 │", "sum += b;"]);
    let f = show(&fx, "4 down enter", 120, 40);
    assert_has(&f, &["› vec_dot", "Source vec.c:10-16", "m missed  loop-vectorize: loop not vectorized"]);
    assert_has(cursor(&f), &["m", "13 │", "for (unsigned i = 0;"]);
    // Another variant has none, and says why.
    assert_has(&show(&fx, "v 4", 120, 30), &["no optimization remarks for this variant"]);
}

#[test]
fn struct_view_shows_padding_and_the_layout_shows_holes() {
    let fx = common::project("structs");
    let list = show(&fx, "5", 120, 30);
    assert_has(&list, &["[5 Structs]", "most padding first", "name", "size", "pad", "waste"]);
    assert_has(line_with(&list, "padded"), &["▸", "struct", "24", "13", "54%", "demo.h:1"]);
    assert_has(line_with(&list, "tight"), &["8", "0%"]);
    assert!(row_of(&list, "padded") < row_of(&list, "tight"));
    assert_has(&show(&fx, "5 / text:tig enter", 120, 30), &["filter \"tig\"", "1/1"]);

    let layout = show(&fx, "5 enter", 120, 40);
    assert_has(
        &layout,
        &["Struct padded", "struct padded  24 bytes, align 8", "padding 13 bytes (54% of the struct) in 2 holes", "offset", "field", "type"],
    );
    assert_has(line_with(&layout, "tag "), &["0", "1", "char"]);
    assert_has(line_with(&layout, "hole: 7 bytes unused"), &["1", "7", "░░░░░░░"]);
    assert_has(line_with(&layout, "weight"), &["8", "double"]);
    assert_has(line_with(&layout, "tail padding: 6 bytes unused"), &["18", "6", "░░░░░░"]);
    // Fields and holes in address order.
    assert!(row_of(&layout, "tag ") < row_of(&layout, "hole: 7 bytes"));
    assert!(row_of(&layout, "hole: 7 bytes") < row_of(&layout, "weight"));
    assert!(row_of(&layout, "id ") < row_of(&layout, "tail padding"));
    assert_has(&layout, &["byte map", "t······· wwwwwwww ii······"]);

    let tight = show(&fx, "5 down enter", 120, 40);
    assert_has(&tight, &["struct tight  8 bytes, align 4", "no padding", "xxxxyyyy"]);
    assert_lacks(&tight, &["hole:"]);
}

// ---------------------------------------------------------------------- function detail

#[test]
fn function_detail_source_has_profile_and_marker_gutters() {
    let fx = common::project("source");
    let f = show(&fx, "enter", 120, 40);
    assert_has(&f, &["› add2", "add2  0x400078  10 bytes  vec.c:3", "[s Source]", "[d Disassembly]", "Source vec.c:3-8"]);
    // One pane, so a row of the frame is a row of the source.
    let f = show(&fx, "enter", 80, 24);
    assert_has(&f, &["━━ Source vec.c:3-8", "6 lines · samples: profile run 3 (7 here)"]);
    assert_has(cursor(&f), &["3 │ int add2(int a, int b)"]);
    // Line 5 has the static finding; line 6 a missed optimization and all 7 samples.
    assert_eq!(gutter(line_with(&f, "int sum = a;")).split_whitespace().collect::<Vec<_>>(), ["!", "5"]);
    assert_eq!(gutter(line_with(&f, "sum += b;")).split_whitespace().collect::<Vec<_>>(), ["7", "m", "6"]);
    assert_eq!(gutter(line_with(&f, "return sum;")).split_whitespace().collect::<Vec<_>>(), ["7"]);
    // Only the function's own lines.
    assert_lacks(&f, &["double vec_dot", "vector helpers"]);

    // Moving to a marked line explains the marker; Enter opens the finding.
    let on_finding = show(&fx, "enter down down", 80, 24);
    assert_has(&on_finding, &["! finding 1  static core.NullDereference: Dereference of null pointer", "Enter open finding 1"]);
    assert_has(&show(&fx, "enter down down enter", 120, 40), &["› add2 › Finding 1", "━━ Finding 1"]);
    let on_remark = show(&fx, "enter down down down", 80, 24);
    assert_has(&on_remark, &["m missed  inline: foo will not be inlined into add2"]);
    assert_lacks(&on_remark, &["Enter open"]);
}

#[test]
fn function_detail_disassembly_is_annotated() {
    let fx = common::project("disasm");
    let f = show(&fx, "enter d", 80, 24);
    assert_has(&f, &["[d Disassembly]", "━━ Disassembly", "6 instructions · samples: profile run 3 (7 here)"]);
    // A source row wherever the line changes, as `abyss dis` prints it.
    assert_has(&f, &["; vec.c:4  {", "; vec.c:5  int sum = a;        // start", "; vec.c:6  sum += b;", "; vec.c:7  return sum;"]);
    assert_has(&f, &["0x400078  push rbp", "0x400079  mov rbp, rsp", "0x40007c  mov eax, edi", "0x400080  pop rbp", "0x400081  ret"]);
    // The sampled instruction carries its count; the others do not.
    assert_has(line_with(&f, "add eax, esi"), &["7 0x40007e"]);
    assert_lacks(line_with(&f, "mov eax, edi"), &["7 0x"]);
    assert!(row_of(&f, "; vec.c:6") < row_of(&f, "add eax, esi"));
    assert!(row_of(&f, "add eax, esi") < row_of(&f, "; vec.c:7"));
    // A source row leads back to that line of the source pane.
    let f = show(&fx, "enter d down enter", 80, 24);
    assert_has(&f, &["[s Source]", "━━ Source"]);
    assert_has(cursor(&f), &["4 │ {"]);
}

#[test]
fn cursor_links_source_disassembly_and_pseudo_c() {
    let fx = common::project("link");
    // Cursor on source line 6 (`sum += b;`): its instruction is marked in the disassembly.
    let f = show(&fx, "enter down down down", 120, 40);
    let add = line_with(&f, "add eax, esi");
    assert!(add.contains("│▸"), "the disassembly cursor follows the source line:\n{f}");
    assert_lacks(line_with(&f, "mov eax, edi"), &["┃", "│▸"]);
    // Line 4 (`{`) covers the two prologue instructions: cursor on the first, mark on the second.
    let f = show(&fx, "enter down", 120, 40);
    assert!(line_with(&f, "push rbp").contains("│▸"), "{f}");
    assert!(line_with(&f, "mov rbp, rsp").contains("│┃"), "{f}");
    // The other way: moving in the disassembly moves the source cursor.
    let f = show(&fx, "enter tab end", 120, 40);
    assert_has(cursor(&f), &["7 │", "return sum;"]);
    // Pseudo-C renders next to the disassembly, whatever the decompiler makes of it.
    let f = show(&fx, "enter tab tab", 120, 40);
    assert_has(&f, &["[d Disassembly]", "[p Pseudo-C]", "━━ Pseudo-C", "── Disassembly", "push rbp"]);
    let f = show(&fx, "enter p down down down down", 120, 40);
    assert_has(&f, &["━━ Pseudo-C"]);
}

#[test]
fn function_detail_facts_pane() {
    let fx = common::project("facts");
    let f = show(&fx, "enter f", 120, 70);
    assert_has(
        &f,
        &[
            "[f Facts]",
            "━━ Facts",
            "── source",
            "int add2(int a, int b)",
            "── machine code",
            "0x400078",
            "── variables",
            "reg rdi",
            "── optimization remarks",
            "foo will not be inlined into add2",
            "── findings (all variants)",
            "core.NullDereference",
            "── profile (latest run)",
        ],
    );
    // Facts alone at 80 columns, and the callers row opens the caller.
    let narrow = show(&fx, "enter f", 80, 24);
    assert_has(&narrow, &["[f Facts]", "━━ Facts"]);
    assert_lacks(&narrow, &["━━ Source", "── Source"]);
    let all = show(&fx, "enter f", 120, 80);
    let row = row_of(&all, "vec_dot  direct") - 4;
    let caller = show(&fx, &format!("enter f {} enter", "down ".repeat(row)), 120, 40);
    assert_has(&caller, &["› add2 › vec_dot", "Source vec.c:10-16"]);
    assert_has(cursor(&caller), &["14 │"]);
}

#[test]
fn panes_follow_the_width() {
    let fx = common::project("width");
    let narrow = show(&fx, "enter", 80, 24);
    assert_has(&narrow, &["[s Source]", " d Disassembly ", "━━ Source"]);
    assert_lacks(&narrow, &["── Disassembly", "instructions"]);
    let narrow_dis = show(&fx, "enter d", 80, 24);
    assert_has(&narrow_dis, &["[d Disassembly]", "━━ Disassembly", "push rbp"]);
    assert_lacks(&narrow_dis, &["━━ Source"]);
    // Two panes at most, however wide the terminal is.
    let wide = show(&fx, "enter", 200, 60);
    assert_has(&wide, &["[s Source]", "[d Disassembly]", " p Pseudo-C", "━━ Source", "── Disassembly", "push rbp"]);
    assert_lacks(&wide, &["[p Pseudo-C]", "── Pseudo-C", "━━ Pseudo-C"]);
    // The window of two slides with the focus: Shift-Tab from source reaches facts ...
    let facts = show(&fx, "enter backtab", 200, 60);
    assert_has(&facts, &["[f Facts]", "━━ Facts", "── Source"]);
    assert_lacks(&facts, &["── Disassembly", "── Pseudo-C"]);
    // ... and `p` brings pseudo-C in next to the disassembly.
    let pseudo = show(&fx, "enter p", 200, 60);
    assert_has(&pseudo, &["[d Disassembly]", "[p Pseudo-C]", "── Disassembly", "━━ Pseudo-C"]);
    assert_lacks(&pseudo, &["── Source", "━━ Source"]);
}

/// True if `a` is to the left of `b` on the line of the frame that contains both.
fn left_of(frame: &str, a: &str, b: &str) -> bool {
    let line = frame
        .lines()
        .find(|l| l.contains(a) && l.contains(b))
        .unwrap_or_else(|| panic!("no line with both `{a}` and `{b}` in:\n{frame}"));
    line.find(a).unwrap() < line.find(b).unwrap()
}

#[test]
fn panes_can_be_rearranged() {
    let fx = common::project("arrange");
    // The default order, with Source and Disassembly showing.
    let f = show(&fx, "enter", 160, 30);
    assert!(left_of(&f, "f Facts", "s Source") && left_of(&f, "s Source", "d Disassembly") && left_of(&f, "d Disassembly", "p Pseudo-C"));
    assert!(left_of(&f, "━━ Source", "── Disassembly"));

    // `>` moves the focused pane one place right: Source swaps with Disassembly, and stays
    // focused and visible. The footer says what the order is now.
    let f = show(&fx, "enter >", 160, 30);
    assert!(left_of(&f, "d Disassembly", "s Source") && left_of(&f, "s Source", "p Pseudo-C"));
    assert!(left_of(&f, "── Disassembly", "━━ Source"));
    assert_has(&f, &["pane order: Facts | Disassembly | Source | Pseudo-C", "= restores the default"]);

    // At the right edge a further `>` changes nothing.
    let edge = show(&fx, "enter > >", 160, 30);
    assert!(left_of(&edge, "p Pseudo-C", "s Source") && left_of(&edge, "── Pseudo-C", "━━ Source"));
    let beyond = show(&fx, "enter > > >", 160, 30);
    assert!(left_of(&beyond, "p Pseudo-C", "s Source") && left_of(&beyond, "── Pseudo-C", "━━ Source"));

    // `<` moves it left, past Facts.
    let f = show(&fx, "enter <", 160, 30);
    assert!(left_of(&f, "s Source", "f Facts") && left_of(&f, "━━ Source", "── Facts"));
    assert_lacks(&f, &["── Disassembly"]);

    // Source next to Pseudo-C, a pair the default order cannot show: move Pseudo-C left
    // of Disassembly, then go back to Source.
    let f = show(&fx, "enter p < s", 160, 30);
    assert!(left_of(&f, "s Source", "p Pseudo-C") && left_of(&f, "p Pseudo-C", "d Disassembly"));
    assert!(left_of(&f, "━━ Source", "── Pseudo-C"));
    assert_lacks(&f, &["── Disassembly", "━━ Disassembly"]);
    // Tab walks the panes in the arranged order: after Source comes Pseudo-C.
    let f = show(&fx, "enter p < s tab", 160, 30);
    assert_has(&f, &["━━ Pseudo-C", "── Source"]);

    // The arrangement belongs to the session, not to one function: it is still there
    // after going back and opening the function again.
    let f = show(&fx, "enter p < esc enter", 160, 30);
    assert!(left_of(&f, "p Pseudo-C", "d Disassembly"));

    // `=` restores the default.
    let f = show(&fx, "enter > > =", 160, 30);
    assert!(left_of(&f, "f Facts", "s Source") && left_of(&f, "s Source", "d Disassembly") && left_of(&f, "d Disassembly", "p Pseudo-C"));
    assert_has(&f, &["pane order: Facts | Source | Disassembly | Pseudo-C"]);
    assert_lacks(&f, &["restores the default"]);

    // One pane at a time on a narrow terminal: the order still decides what Tab reaches.
    let f = show(&fx, "enter > tab", 80, 24);
    assert_has(&f, &["━━ Pseudo-C"]);
}

#[test]
fn pane_order_is_remembered_only_by_the_interactive_ui() {
    let fx = common::project("layout");
    let file = fx.dir.join("config").join("tui.json");
    let opts = TuiOptions { layout_file: Some(file.clone()), ..TuiOptions::default() };

    // Rendering a frame (for a test, or for an agent) never writes the layout.
    dump(&fx.project, &opts, "enter >", 160, 30).unwrap();
    assert!(!file.exists());

    // The interactive application writes it as soon as the user rearranges.
    let mut app = App::new(&fx.project, &opts);
    app.set_persist_layout(true);
    for key in [Key::Enter, Key::Char('p'), Key::Char('<')] {
        app.handle_key(key);
        app.frame(160, 30).unwrap();
    }
    let saved: String = std::fs::read_to_string(&file).unwrap().split_whitespace().collect();
    assert!(saved.contains(r#""function_panes":["facts","source","pseudo-c","disassembly"]"#), "{saved}");

    // The next session starts from it, and so does a frame rendered for an agent.
    let f = dump(&fx.project, &opts, "enter", 160, 30).unwrap();
    assert!(left_of(&f, "s Source", "p Pseudo-C") && left_of(&f, "p Pseudo-C", "d Disassembly"));
    assert!(left_of(&f, "━━ Source", "── Pseudo-C"));

    // A layout file that makes no sense is ignored rather than trusted.
    std::fs::write(&file, "{ not a layout").unwrap();
    let f = dump(&fx.project, &opts, "enter", 160, 30).unwrap();
    assert!(left_of(&f, "s Source", "d Disassembly") && left_of(&f, "d Disassembly", "p Pseudo-C"));

    // Without a layout file nothing is read or written, whatever the keys.
    let mut app = App::new(&fx.project, &TuiOptions::default());
    app.set_persist_layout(true);
    for key in [Key::Enter, Key::Char('>')] {
        app.handle_key(key);
        app.frame(160, 30).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{ not a layout");
}

#[test]
fn wide_terminals_preview_the_selected_row() {
    let fx = common::project("preview");
    let f = show(&fx, "", 200, 60);
    assert_has(&f, &["━━ Functions", "── Facts add2", "── source", "int add2(int a, int b)"]);
    let f = show(&fx, "2 down", 200, 60);
    assert_has(&f, &["── Finding 1", "> path: analyzer path, in order (2 steps)"]);
    let f = show(&fx, "3 end", 200, 60);
    assert_has(&f, &["── Run 1", "hello from run one"]);
    let f = show(&fx, "4", 200, 60);
    assert_has(&f, &["── Remark", "foo will not be inlined into add2", "── vec.c:6", "▸     6 │     sum += b;"]);
    let f = show(&fx, "5", 200, 60);
    assert_has(&f, &["── Struct padded", "hole: 7 bytes unused"]);
    // No preview at 120 columns.
    assert_lacks(&show(&fx, "", 120, 40), &["── Facts add2"]);
}

#[test]
fn only_arrow_keys_move_and_scroll() {
    let fx = common::project("arrows");
    // Rows of the frame between the tab bar and the footer: the part a scroll would change.
    let body = |frame: &str| frame.lines().skip(2).take(20).map(String::from).collect::<Vec<_>>();

    // In a list the arrows move the cursor and switch views ...
    let start = show(&fx, "", 120, 30);
    assert_ne!(body(&show(&fx, "down", 120, 30)), body(&start));
    assert_eq!(body(&show(&fx, "down up", 120, 30)), body(&start));
    assert_eq!(body(&show(&fx, "end home", 120, 30)), body(&start));
    assert_eq!(body(&show(&fx, "pgdn pgup", 120, 30)), body(&start));
    assert_has(&show(&fx, "right", 120, 30), &["[2 Findings"]);
    assert_has(&show(&fx, "right left", 120, 30), &["[1 Functions]"]);
    // ... and the letters that used to do the same no longer do anything.
    assert_eq!(body(&show(&fx, "j k l h g G J K space 0 ctrl-d ctrl-u", 120, 30)), body(&start));

    // In a detail pane: arrows move and scroll sideways, letters do not.
    let opened = show(&fx, "enter", 80, 24);
    assert_ne!(cursor(&show(&fx, "enter down down", 80, 24)), cursor(&opened));
    assert_ne!(body(&show(&fx, "enter right", 80, 24)), body(&opened));
    assert_eq!(body(&show(&fx, "enter right left", 80, 24)), body(&opened));
    // Home goes to the top of the pane and back to the first column.
    assert_eq!(body(&show(&fx, "enter right home", 80, 24)), body(&show(&fx, "enter home", 80, 24)));
    assert_eq!(body(&show(&fx, "enter j j k l h g G space 0 ctrl-d ctrl-u", 80, 24)), body(&opened));
    assert_has(&opened, &["←/→ scroll"]);

    // The preview beside a list (wide terminals) scrolls with Shift and the arrows.
    let wide = show(&fx, "", 200, 12);
    assert_has(&wide, &["Shift-↑↓ scroll"]);
    let scrolled = show(&fx, "shift-down", 200, 12);
    assert_ne!(body(&scrolled), body(&wide));
    assert_eq!(cursor(&scrolled).split('│').next(), cursor(&wide).split('│').next(), "the list itself does not move");
    assert_eq!(body(&show(&fx, "shift-down shift-up", 200, 12)), body(&wide));
    assert_eq!(body(&show(&fx, "J K", 200, 12)), body(&wide));

    // The help overlay lists arrows, not letters, for moving.
    let help = show(&fx, "?", 120, 50);
    assert_has(&help, &["↑ ↓", "← →  scroll sideways", "Shift-↑ Shift-↓ scroll the preview pane"]);
    assert_lacks(&help, &["j k", "h l", "J K"]);
}

#[test]
fn slash_finds_text_in_a_detail_pane() {
    let fx = common::project("find");
    // In a finding: the cursor follows the text as it is typed.
    let typing = show(&fx, "2 enter / text:FREED:", 120, 50);
    assert_has(&typing, &["/FREED:", "find in this pane"]);
    assert_has(cursor(&typing), &["- freed: where the memory was freed"]);
    // Enter keeps the match; n and N go to the next and previous one, wrapping.
    let kept = show(&fx, "2 enter / text:vec_ enter", 120, 50);
    assert_has(&kept, &["match 1/", "for \"vec_\""]);
    assert_has(cursor(&kept), &["where", "vec_dot"]);
    let next = show(&fx, "2 enter / text:vec_ enter n", 120, 50);
    assert_has(&next, &["match 2/"]);
    assert_has(cursor(&next), &["#0", "vec_dot", "vec.c:14"]);
    assert_has(cursor(&show(&fx, "2 enter / text:vec_ enter n N", 120, 50)), &["where", "vec_dot"]);
    // Backwards from the first match wraps to the last one, the frame heading of the locals.
    assert_has(cursor(&show(&fx, "2 enter / text:vec_ enter N", 120, 50)), &[" = ", "vec_dot", "vec.c:14"]);
    // Esc puts the cursor back; a text that is nowhere says so.
    assert_has(cursor(&show(&fx, "2 enter down down / text:freed esc", 120, 50)), &["variant"]);
    let none = show(&fx, "2 enter / text:nowhere enter", 120, 50);
    assert_has(&none, &["no line in this pane contains \"nowhere\""]);
    assert_has(cursor(&none), &["finding 2"]);
    assert_has(&show(&fx, "2 enter n", 120, 50), &["nothing to repeat"]);
    // In a function: the focused pane is searched, and the other panes follow the cursor.
    let f = show(&fx, "enter d / text:pop enter", 120, 40);
    assert_has(&f, &["match 1/1"]);
    assert!(f.lines().any(|l| l.contains("│▸") && l.contains("pop rbp")), "{f}");
    assert_has(cursor(&f), &["7 │", "return sum;"]);
}

// ------------------------------------------------------------------ empty and error states

#[test]
fn a_project_without_a_report_says_what_to_do() {
    let fx = common::empty_project("noreport");
    for (w, h) in [(80, 24), (200, 60)] {
        let f = show(&fx, "", w, h);
        assert_has(&f, &["no report", "the report is empty", "abyss build -- <your build command>"]);
    }
    // Every key is harmless here.
    let f = show(&fx, "down up enter tab 2 3 4 5 / v b s a f esc ? esc r", 100, 30);
    assert_has(&f, &["the report is empty"]);
}

#[test]
fn a_report_without_builds_says_so() {
    let fx = common::empty_project("nobuilds");
    drop(fx.db());
    let f = show(&fx, "", 100, 30);
    assert_has(&f, &["the report has no builds yet", "abyss build"]);
    assert_has(&show(&fx, "2 enter down 3 enter esc", 100, 30), &["the report has no builds yet"]);
    // A variant that does not exist is named, with the ones that do.
    let fx = common::project("novariant");
    let f = show_variant(&fx, "tsan", "");
    assert_has(&f, &["has no variant `tsan`", "plain"]);
}

#[test]
fn a_variant_without_binaries_still_shows_its_other_views() {
    let fx = common::project("nobinary");
    let f = show_variant(&fx, "lto", "");
    assert_has(&f, &["variant lto", "binary none indexed", "variant `lto` has no indexed binary", "still available"]);
    assert_has(&show_variant(&fx, "lto", "enter down up esc"), &["has no indexed binary"]);
    assert_has(&show_variant(&fx, "lto", "2"), &["heap-use-after-free"]);
    assert_has(&show_variant(&fx, "lto", "3"), &["Runs · all variants", "1/3"]);
    // A finding frame opens as a plain file when there is no binary to find the function in.
    let f = show_variant(&fx, "lto", "2 enter down enter");
    assert_has(&f, &["Source vec.c"]);
}

#[test]
fn a_missing_binary_disables_only_the_machine_code_panes() {
    let fx = common::project("missing");
    // The asan binary was never written to disk. Its largest function is vec_dot.
    let f = show_variant(&fx, "asan", "enter");
    assert_has(&f, &["variant asan", "vec_dot  0x2000", "Source vec.c:10-16", "double vec_dot(", "── Disassembly"]);
    assert_has(&f, &["disassembly unavailable", "is missing", "`abyss build`", "still works"]);
    let f = show_variant(&fx, "asan", "enter tab tab");
    assert_has(&f, &["pseudo-C unavailable", "is missing"]);
    let f = show_variant(&fx, "asan", "enter f");
    assert_has(&f, &["── machine code", "0x2000"]);
}

#[test]
fn a_binary_that_changed_since_indexing_is_reported() {
    let fx = common::project("changed");
    let mut other = common::ADD2_CODE;
    other[10] = 0xcc;
    std::fs::write(fx.exe(), common::tiny_elf(&other)).unwrap();
    let f = show(&fx, "enter tab", 120, 40);
    assert_has(&f, &["disassembly unavailable", "changed since it was", "(build id differs)", "`abyss build`"]);
    assert_has(&f, &["int add2(int a, int b)"]);
    // Not an ELF file at all.
    std::fs::write(fx.exe(), b"not an elf").unwrap();
    assert_has(&show(&fx, "enter tab", 120, 40), &["disassembly unavailable"]);
}

#[test]
fn code_outside_the_file_and_missing_sources_are_explained() {
    let fx = common::project("nobytes");
    // vec_dot's address is not backed by the tiny executable.
    let f = show(&fx, "down enter tab", 120, 40);
    assert_has(&f, &["vec_dot  0x500000", "disassembly unavailable", "are not in the file"]);
    // memcpy has no source location.
    let f = show(&fx, "a end enter", 120, 40);
    assert_has(&f, &["memcpy  0x600000", "[d Disassembly]"]);
    let f = show(&fx, "a end enter s", 120, 40);
    assert_has(&f, &["no source location is recorded for this function"]);
    // The source file disappears: facts remain, the text is said to be unavailable.
    std::fs::remove_file(fx.dir.join("vec.c")).unwrap();
    let f = show(&fx, "enter", 120, 40);
    assert_has(&f, &["cannot read vec.c", "push rbp"]);
}

#[test]
fn a_source_file_edited_after_the_build_is_flagged() {
    let fx = common::project("stale");
    fx.db().conn.execute("UPDATE variant SET built_at = 1000", []).unwrap();
    let f = show(&fx, "enter", 120, 40);
    assert_has(&f, &["vec.c was edited after plain was built"]);
    // A file shorter than the recorded line is explained, not shown out of range.
    std::fs::write(fx.dir.join("vec.c"), "int x;\n").unwrap();
    let f = show(&fx, "enter", 120, 40);
    assert_has(&f, &["vec.c has 1 lines, but this code was recorded at line 3"]);
}

#[test]
fn no_profile_is_said_explicitly() {
    let fx = common::project("noprofile");
    fx.db().conn.execute("DELETE FROM sample", []).unwrap();
    let f = show(&fx, "enter", 120, 40);
    assert_has(&f, &["no profile recorded for plain"]);
    assert_has(&show(&fx, "3 enter", 120, 40), &["profile   no samples recorded"]);
    let list = show(&fx, "", 120, 30);
    assert_lacks(line_with(&list, "add2"), &["70.0"]);
}

#[test]
fn a_binary_without_debug_info_is_labelled() {
    let fx = common::project("nodwarf");
    let db = fx.db();
    db.conn.execute("UPDATE binary SET has_dwarf = 0 WHERE id = 1", []).unwrap();
    db.conn.execute("UPDATE function SET file_id = NULL, line = NULL WHERE binary_id = 1", []).unwrap();
    drop(db);
    let f = show(&fx, "", 120, 30);
    assert_has(&f, &["binary demo (no debug info)", "no functions to list", "a shows all code", "no debug info"]);
    let f = show(&fx, "a", 120, 30);
    assert_has(&f, &["add2", "memcpy"]);
    let f = show(&fx, "a s enter", 120, 40);
    assert_has(&f, &["[d Disassembly]", "[p Pseudo-C]"]);
}

// ------------------------------------------------------------------------------ robustness

const TOUR: &[&str] = &[
    "",
    "down down up enter tab tab tab tab esc",
    "enter f down down enter esc d end home p down down s pgdn pgup pgdn pgup right right left left esc",
    "a s s s s s s s S / text:x backspace backspace backspace esc",
    "2 f f enter end home pgdn pgup enter esc esc esc",
    "2 enter down down down down down down down down enter down enter esc esc esc esc",
    "3 enter end i i esc down enter esc a a",
    "4 f f f f enter esc shift-down shift-up",
    "5 enter end esc down enter right right right left esc / text:pad enter esc",
    "v v v V b B r ? down down up pgdn pgup x ? q",
    "tab tab tab tab tab backtab backtab left right home end pgdn",
    "enter d / text:mov enter n n N / text:zzz esc ] ] [ enter esc f / text:a backspace backspace n",
];

#[test]
fn every_view_renders_at_80x24_and_200x60() {
    let fx = common::project("sizes");
    for keys in TOUR {
        for (w, h) in [(80, 24), (200, 60), (120, 40), (100, 30)] {
            let f = show(&fx, keys, w, h);
            assert_eq!(f.lines().count(), h as usize, "{keys} at {w}x{h}");
            assert!(f.lines().all(|l| l.chars().count() <= w as usize), "{keys} at {w}x{h}:\n{f}");
            assert!(f.starts_with(" abyss"), "{keys} at {w}x{h}:\n{f}");
        }
    }
}

#[test]
fn tiny_and_odd_terminal_sizes_do_not_panic() {
    let fx = common::project("tiny");
    let empty = common::empty_project("tiny-empty");
    for (w, h) in [(1, 1), (2, 2), (5, 3), (10, 5), (20, 5), (21, 6), (24, 8), (30, 4), (40, 10), (79, 7), (300, 6), (8, 80), (500, 120)] {
        for keys in TOUR {
            let f = show(&fx, keys, w, h);
            assert_eq!(f.lines().count(), h as usize);
            show(&empty, keys, w, h);
        }
    }
}

#[test]
fn keys_after_esc_at_top_level_are_harmless() {
    let fx = common::project("esc");
    let f = show(&fx, "esc esc esc down up enter esc esc esc backspace backspace 2 esc enter esc esc 9 0 - = x y z", 100, 30);
    assert_has(&f, &["Findings · all facets"]);
    let f = show(&fx, "esc ? esc esc / esc esc / enter esc pgdn pgup home end end home", 100, 30);
    assert_has(&f, &["Functions · user code", "1/2"]);
    // q ends the script: keys after it are not delivered.
    let f = show(&fx, "2 q 3", 100, 30);
    assert_has(&f, &["[2 Findings 2]"]);
}

#[test]
fn help_overlay_lists_the_keys() {
    let fx = common::project("help");
    let f = show(&fx, "?", 120, 50);
    assert_has(&f, &["abyss keys", "Everywhere", "next / previous variant", "Lists", "Details", "Marks", "any key closes"]);
    let scrolled = show(&fx, "? down down down", 80, 14);
    assert_has(&scrolled, &["j/k scroll"]);
    assert_lacks(&show(&fx, "? x", 120, 50), &["abyss keys"]);
}

#[test]
fn unknown_key_names_are_an_error() {
    let fx = common::project("keys");
    let err = dump(&fx.project, &TuiOptions::default(), "down pagedwn", 80, 24).unwrap_err();
    assert!(err.to_string().contains("unknown key `pagedwn`"), "{err}");
}

#[test]
fn report_text_cannot_inject_terminal_control() {
    let fx = common::project("escape");
    fx.db().conn.execute("UPDATE run SET stdout_tail = 'a\x1b[2Jb\tc\r\nnext' WHERE id = 1", []).unwrap();
    fx.db().conn.execute("UPDATE finding SET message = 'evil\x1b]0;title\x07 message' WHERE id = 1", []).unwrap();
    for keys in ["3 end enter", "2 down enter", "2"] {
        let f = show(&fx, keys, 120, 40);
        assert!(!f.contains('\x1b') && !f.contains('\x07') && !f.contains('\t'), "{f:?}");
    }
    assert_has(&show(&fx, "3 end enter", 120, 40), &["a·[2Jb"]);
}

#[test]
fn many_rows_scroll_and_report_what_was_left_out() {
    let fx = common::project("many");
    let db = fx.db();
    db.conn.execute_batch("BEGIN").unwrap();
    for i in 0..6000 {
        db.conn
            .execute(
                "INSERT INTO function(binary_id, name, display, addr, size, file_id, line) VALUES (1, ?1, ?1, ?2, 4, 1, 1)",
                abyss_db::rusqlite::params![format!("gen_{i:05}"), 0x70_0000 + i * 4],
            )
            .unwrap();
    }
    db.conn.execute_batch("COMMIT").unwrap();
    drop(db);
    let f = show(&fx, "s s", 120, 30);
    assert_has(&f, &["1/5000 (+1002 not loaded; narrow with /)"]);
    let f = show(&fx, "s s end", 120, 30);
    assert_has(&f, &["5000/5000", "gen_04998"]);
    let f = show(&fx, "s s / text:gen_059", 120, 30);
    assert_has(&f, &["1/100", "gen_05900"]);
    assert_lacks(&f, &["not loaded"]);
    let f = show(&fx, "s s pgdn pgdn pgdn", 120, 30);
    assert!(cursor(&f).contains("gen_000"), "{f}");
}

#[test]
fn garbage_in_the_report_does_not_panic() {
    let fx = common::project("garbage");
    let db = fx.db();
    let c = &db.conn;
    let long = "x".repeat(20_000);
    let max = i64::MAX;
    c.pragma_update(None, "foreign_keys", false).unwrap();
    use abyss_db::rusqlite::params;
    // Functions: empty and enormous names, wide characters, impossible addresses and sizes.
    for (name, addr, size, line, frame) in [
        ("", -1i64, max, -5i64, -1i64),
        ("漢字関数(引数) — 説明", max, max, max, max),
        (long.as_str(), 0, 0, 0, 0),
        ("tab\tand\nnewline\u{1b}[31m", common::ADD2 as i64 + 3, 4, 2, 8),
        ("huge_in_file", common::ADD2 as i64, 1 << 40, 1, 8),
    ] {
        c.execute(
            "INSERT INTO function(binary_id, name, display, addr, size, file_id, line, frame_size) VALUES (1, ?1, ?1, ?2, ?3, 1, ?4, ?5)",
            params![name, addr, size, line, frame],
        )
        .unwrap();
        c.execute(
            "INSERT INTO src_function(variant_id, name, display, file_id, line, end_line, signature, is_static, is_inline, complexity)
             VALUES (1, ?1, ?1, 1, ?2, ?3, ?1, 7, -3, ?2)",
            params![name, line, -line],
        )
        .unwrap();
        c.execute(
            "INSERT INTO remark(variant_id, kind, pass, name, function, file_id, line, col, message) VALUES (1, 'missed', ?1, ?1, ?1, 999, ?2, NULL, ?1)",
            params![name, line],
        )
        .unwrap();
    }
    c.execute_batch(&format!(
        "INSERT INTO line(binary_id, addr, end_addr, file_id, line) VALUES (1, {a}, {a} - 50, 1, -3), (1, {a} + 1, {max}, 1, {max}), (1, -1, 5, 999, 0);
         INSERT INTO inline_site(binary_id, function_id, callee, low, high, call_file_id, call_line, depth) VALUES (1, 1, '', {max}, -1, 999, -1, -9), (1, 1, 'x\ny', {a}, {a} + 4, NULL, NULL, {max});
         INSERT INTO variable(function_id, name, type, kind, location, decl_line) VALUES (1, '', '', '', '', {max});
         INSERT INTO record(id, variant_id, name, kind, file_id, line, size, align, padding) VALUES
            (10, 1, '', 'union', 999, -1, -8, -1, -3), (11, 1, 'wild', 'struct', 1, {max}, {max}, {max}, {max}), (12, 1, 'bits', 'struct', 1, 1, 4, 4, NULL);
         INSERT INTO record_field(record_id, idx, name, type, offset_bits, size_bits) VALUES
            (11, 0, 'a', 'int', {max}, {max}), (11, 1, '', '', -64, -64), (11, 2, 'z', 'char\n[3]', 8, 0),
            (12, 0, 'lo', 'unsigned', 0, 3), (12, 1, 'hi', 'unsigned', 5, 11), (12, 2, 'late', 'char', 24, 8);
         INSERT INTO run(id, variant_id, kind, argv, started_at, duration_ms, status, exit_code, signal, stdout_tail, stderr_tail, note)
            VALUES (50, 1, '', 'not json', {max}, -1, '', {max}, '', NULL, NULL, NULL), (51, NULL, 'perf', '[1, {{\"a\": 2}}, null]', -1, {max}, 'running', NULL, NULL, '', '', '');
         INSERT INTO probe(id, run_id, location, exprs, hits, truncated) VALUES (50, 50, '', '{{}}', -4, 9), (51, 50, 'x', '[]', 3, 0), (52, 50, 'y', '[\"a\"]', 1, 1);
         INSERT INTO probe_hit(probe_id, seq, thread, vals) VALUES (50, 1, 1, 'nope'), (52, -1, -1, '[1, [2], {{\"k\": null}}, 4]'), (52, 2, 2, '[]');
         INSERT INTO stack(id, hash, depth) VALUES (50, 'g', 2);
         INSERT INTO stack_frame(stack_id, idx, binary_id, addr, function_id, name) VALUES (50, 0, 1, -1, NULL, ''), (50, 1, 999, {max}, 999, '[?]');
         INSERT INTO sample(run_id, stack_id, tid, count) VALUES (50, 50, 1, {max} / 4), (51, 50, 1, -7), (3, 50, 9, 0);
         INSERT INTO finding(id, facet, rule, severity, message, file_id, line, col, function, variant_id, run_id, fingerprint, detail) VALUES
            (50, '', '', '', '', 999, -1, -1, '', 1, 50, 'a', 'not json {{'),
            (51, 'asan', 'r', 'error', 'm', NULL, NULL, NULL, NULL, NULL, NULL, 'b', '[1, 2]'),
            (52, 'x', 'y', 'note', 'z', 1, {max}, {max}, 'add2', 1, NULL, 'c', '{{\"n\": 1, \"s\": \"t\", \"l\": [1, null, {{}}], \"o\": {{}}}}');
         INSERT INTO finding_frame(finding_id, stack, idx, function, file_id, line, addr, module, note) VALUES
            (50, '', 0, NULL, NULL, NULL, NULL, NULL, NULL), (50, 'locals', -1, '', 999, -1, -1, '', ''), (50, 'locals', 0, 'f', 1, 2, 3, 'm', 'no equals sign'),
            (50, 'path', {max}, 'add2', 1, {max}, {max}, NULL, ' = '), (50, 'unheard-of', 0, 'add2', 1, 5, 1, NULL, 'n');",
        a = common::ADD2
    ))
    .unwrap();
    // Strings far longer than any screen.
    c.execute("UPDATE run SET stdout_tail = ?1, note = ?1, argv = ?2 WHERE id = 1", params![long.repeat(3), format!("[\"{long}\"]")]).unwrap();
    c.execute("UPDATE finding SET message = ?1, function = ?1 WHERE id = 1", params![long]).unwrap();
    drop(db);
    // A source path that is not a file must not be read (a FIFO would block forever).
    std::fs::remove_file(fx.dir.join("demo.h")).unwrap();
    std::fs::create_dir(fx.dir.join("demo.h")).unwrap();

    for keys in TOUR.iter().copied().chain(["a end enter f end d end p end s end", "a home enter tab tab tab", "5 end enter end 5 home enter end", "3 home enter end i end", "2 end enter end ] ] [ enter / text:zz enter n N"]) {
        for (w, h) in [(80, 24), (200, 60), (37, 9)] {
            let f = show(&fx, keys, w, h);
            assert_eq!(f.lines().count(), h as usize, "{keys} at {w}x{h}");
        }
    }
    // Every function opens on every pane, every struct and finding and run opens.
    let functions = 3 + 5;
    for i in 0..functions {
        for pane in ["f", "s", "d", "p"] {
            let keys = format!("a s s {} enter {pane} end home pgdn right right enter", "down ".repeat(i));
            show(&fx, &keys, 120, 40);
            show(&fx, &keys, 200, 50);
        }
    }
    for view in ["2", "3", "4", "5"] {
        for i in 0..8 {
            let keys = format!("{view} {} enter end home ] ] [ enter esc / text:a enter n n N", "down ".repeat(i));
            show(&fx, &keys, 120, 40);
            show(&fx, &keys, 200, 50);
        }
    }
    // The struct with bit-fields shows them at bit precision, with the gap between them.
    let list = show(&fx, "5 / text:bits enter enter", 120, 40);
    assert_has(&list, &["struct bits", "0.0", "3b", "0.5", "11b", "hole: 2 bits unused", "hole: 1 byte unused"]);
    // The directory is reported as unreadable, not read.
    let f = show(&fx, "5 / text:padded enter enter enter", 120, 40);
    assert_has(&f, &["━━ Struct padded", "cannot open demo.h: no such file on this machine"]);
}

// ------------------------------------------------------------------------- live refresh

fn insert_finding(fx: &Fixture, rule: &str, line: i64) -> i64 {
    fx.db()
        .add_finding(&abyss_db::NewFinding {
            facet: "ubsan".into(),
            rule: rule.into(),
            severity: "error".into(),
            message: format!("{rule} at line {line}"),
            file: Some(fx.path("vec.c")),
            line: Some(line),
            function: Some("add2".into()),
            variant_id: Some(2),
            ..Default::default()
        })
        .unwrap()
}

#[test]
fn refresh_marks_new_findings_and_runs_and_keeps_the_selection() {
    let fx = common::project("refresh");
    let mut app = App::new(&fx.project, &TuiOptions::default());
    app.handle_key(Key::Char('2'));
    app.handle_key(Key::Down);
    let before = app.frame(120, 30).unwrap();
    assert_has(cursor(&before), &["core.NullDereference"]);
    assert_lacks(&before, &["+1"]);
    // Nothing changed: a refresh is free and changes nothing.
    assert!(!app.refresh(false));

    // Another process records a finding and a run.
    insert_finding(&fx, "signed-integer-overflow", 6);
    fx.db()
        .conn
        .execute(
            "INSERT INTO run(id, variant_id, kind, argv, started_at, status) VALUES (9, 1, 'gdb', '[\"demo\",\"again\"]', 2000, 'running')",
            [],
        )
        .unwrap();
    assert!(app.refresh(false));
    let after = app.frame(120, 30).unwrap();
    assert_has(&after, &["[2 Findings 3 +1]", " 3 Runs 4 +1 ", "1 new finding, 1 new run"]);
    // The new row is marked, sorts above the selected one, and the selection did not move off it.
    assert_has(line_with(&after, "signed-integer-overflow"), &["+"]);
    assert_has(cursor(&after), &["core.NullDereference"]);
    assert_has(&after, &["3/3"]);

    // The runs list shows the running run; leaving a list acknowledges its news.
    app.handle_key(Key::Char('3'));
    let runs = app.frame(120, 30).unwrap();
    assert_has(line_with(&runs, "demo again"), &["*", "running"]);
    assert_lacks(&runs, &["Findings 3 +1"]);
    assert_has(&runs, &["[3 Runs 4 +1]"]);
    app.handle_key(Key::Char('2'));
    let back = app.frame(120, 30).unwrap();
    assert_lacks(&back, &["+1"]);
    assert_lacks(line_with(&back, "signed-integer-overflow"), &["+"]);
}

#[test]
fn an_open_detail_follows_the_report() {
    let fx = common::project("follow");
    let mut app = App::new(&fx.project, &TuiOptions::default());
    for key in [Key::Char('3'), Key::End, Key::Enter, Key::Down, Key::Down] {
        app.handle_key(key);
        app.frame(120, 40).unwrap();
    }
    let before = app.frame(120, 40).unwrap();
    assert_has(&before, &["hello from run one", "3/"]);
    fx.db().conn.execute("UPDATE run SET stdout_tail = 'second thoughts', status = 'signaled', signal = 'SIGSEGV' WHERE id = 1", []).unwrap();
    assert!(app.refresh(false));
    let after = app.frame(120, 40).unwrap();
    assert_has(&after, &["second thoughts", "signaled", "SIGSEGV", "3/"]);
    assert_lacks(&after, &["hello from run one"]);

    // A function detail survives its binary being indexed again under new ids.
    let mut app = App::new(&fx.project, &TuiOptions::default());
    for key in [Key::Enter, Key::Down, Key::Down] {
        app.handle_key(key);
        app.frame(120, 40).unwrap();
    }
    assert_has(&app.frame(120, 40).unwrap(), &["Source vec.c:3-8", "push rbp"]);
    let db = fx.db();
    db.conn.pragma_update(None, "foreign_keys", false).unwrap();
    db.conn.execute("UPDATE function SET id = id + 100 WHERE binary_id = 1", []).unwrap();
    db.conn.execute("UPDATE stack_frame SET function_id = function_id + 100", []).unwrap();
    db.conn.execute("UPDATE variable SET function_id = function_id + 100", []).unwrap();
    drop(db);
    assert!(app.refresh(false));
    let f = app.frame(120, 40).unwrap();
    assert_has(&f, &["Source vec.c:3-8", "push rbp", "samples: profile run 3 (7 here)"]);
    assert_has(cursor(&f), &["5 │"]);
    // ... and is closed, with a reason, when the function is gone.
    fx.db().conn.execute("DELETE FROM function WHERE name = 'add2'", []).unwrap();
    assert!(app.refresh(false));
    let f = app.frame(120, 40).unwrap();
    assert_has(&f, &["Functions · user code", "add2 is not in the binary of variant plain"]);
}

#[test]
fn a_locked_report_is_retried_not_fatal() {
    let fx = common::project("locked");
    // With a rollback journal (a report not created by this abyss, or on a filesystem
    // without WAL) a writer shuts readers out completely.
    let writer = abyss_db::rusqlite::Connection::open(fx.project.db_path()).unwrap();
    let mode: String = writer.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0)).unwrap();
    assert_eq!(mode, "delete");
    let mut app = App::new(&fx.project, &TuiOptions::default());
    let before = app.frame(120, 30).unwrap();
    assert_has(&before, &["● live", "add2"]);

    writer.execute_batch("BEGIN EXCLUSIVE; INSERT INTO file(path) VALUES ('/x.c');").unwrap();
    let started = std::time::Instant::now();
    app.refresh(true);
    for key in [Key::Char('2'), Key::Enter, Key::Down, Key::Esc, Key::Char('1'), Key::Enter, Key::Esc, Key::Char('s')] {
        app.handle_key(key);
        app.frame(120, 30).unwrap();
    }
    let during = app.frame(120, 30).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "a busy report must not stall the UI");
    // The last good data stays on screen and the state is named.
    assert_has(&during, &["○ report busy", "report busy, showing the last good read", "add2", "vec_dot"]);

    writer.execute_batch("COMMIT").unwrap();
    assert!(app.refresh(false));
    let after = app.frame(120, 30).unwrap();
    assert_has(&after, &["● live", "add2", "sort size"]);
    assert_lacks(&after, &["report busy"]);
    // The sort asked for while the report was busy is applied now.
    assert!(row_of(&after, "vec_dot ") < row_of(&after, "add2"));
}

#[test]
fn a_writer_in_the_middle_of_a_transaction_does_not_disturb_reads() {
    let fx = common::project("writing");
    let mut app = App::new(&fx.project, &TuiOptions::default());
    // An agent's run is being recorded: an open write transaction on the WAL report.
    let writer = fx.db();
    writer.conn.execute_batch("BEGIN IMMEDIATE; INSERT INTO file(path) VALUES ('/y.c');").unwrap();
    writer
        .conn
        .execute(
            "INSERT INTO run(id, variant_id, kind, argv, started_at, status) VALUES (7, 1, 'gdb', '[\"demo\"]', 3000, 'running')",
            [],
        )
        .unwrap();
    app.refresh(true);
    for key in [Key::Char('3'), Key::Enter, Key::Esc, Key::Char('2'), Key::Enter] {
        app.handle_key(key);
        assert_has(&app.frame(120, 30).unwrap(), &["● live"]);
    }
    // Uncommitted rows are not shown; once committed they arrive with the next refresh.
    app.handle_key(Key::Char('3'));
    assert_has(&app.frame(120, 30).unwrap(), &["[3 Runs 3]", "1/3"]);
    writer.conn.execute_batch("COMMIT").unwrap();
    assert!(app.refresh(false));
    let f = app.frame(120, 30).unwrap();
    assert_has(&f, &["[3 Runs 4 +1]", "running"]);
}

#[test]
fn a_report_that_appears_or_is_rebuilt_is_picked_up() {
    let fx = common::empty_project("appear");
    let mut app = App::new(&fx.project, &TuiOptions::default());
    assert_has(&app.frame(100, 30).unwrap(), &["the report is empty"]);
    assert!(!app.refresh(false));
    // The first build is recorded.
    let db = fx.db();
    let rev = db.ensure_revision("first").unwrap();
    db.ensure_variant(rev, "plain", "plain", "x86_64", "-g").unwrap();
    drop(db);
    assert!(app.refresh(false));
    assert_has(&app.frame(100, 30).unwrap(), &["@ first", "variant plain 1/1", "has no indexed binary"]);
    // The report is deleted and rebuilt: the old connection must not be trusted.
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", fx.project.db_path().display()));
    }
    assert!(app.refresh(false));
    assert_has(&app.frame(100, 30).unwrap(), &["the report is empty"]);
    let db = fx.db();
    db.ensure_revision("second").unwrap();
    drop(db);
    assert!(app.refresh(false));
    assert_has(&app.frame(100, 30).unwrap(), &["revision `second` has no variant"]);
}

// -------------------------------------------------------------------------- real project

/// The example project of the repository, if it is there. `cargo test -p abyss-tui -- --ignored`
#[test]
#[ignore = "needs examples/demo with its report (read-only)"]
fn tour_of_the_example_project() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/demo");
    let project = abyss_db::project::Project::find(Some(&dir)).unwrap();
    for variant in [None, Some("asan"), Some("lto"), Some("plain@riscv64"), Some("lto@riscv64")] {
        let opts = TuiOptions { variant: variant.map(String::from), ..TuiOptions::default() };
        for keys in TOUR {
            for (w, h) in [(80, 24), (120, 40), (200, 60), (30, 8)] {
                let f = dump(&project, &opts, keys, w, h).unwrap();
                assert_eq!(f.lines().count(), h as usize);
            }
        }
        // A spread of the binary's functions (all of them when there are few) opens with
        // every pane, at one and two panes wide.
        let list = dump(&project, &opts, "a s s", 120, 30).unwrap();
        let title = list.lines().nth(2).unwrap();
        let total: usize = title.rsplit('/').next().and_then(|t| t.split(|c: char| !c.is_ascii_digit()).next()).unwrap().parse().unwrap();
        assert!(total > 10, "{list}");
        let step = (total / 40).max(1);
        for i in (0..total).step_by(step) {
            let keys = format!("a s s {} enter tab tab tab tab down down pgdn", "down ".repeat(i));
            for (w, h) in [(80, 24), (120, 40), (200, 60)] {
                let f = dump(&project, &opts, &keys, w, h).unwrap();
                assert!(f.contains("Disassembly") && f.contains("Pseudo-C"), "{keys}\n{f}");
            }
        }
    }
}
