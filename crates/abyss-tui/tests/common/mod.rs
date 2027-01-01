//! A small hand-made project for the UI tests: sources on disk, a tiny ELF executable
//! written byte by byte (no compiler), and a report filled through `abyss_db`.

#![allow(dead_code)]

use abyss_db::project::Project;
use abyss_db::rusqlite::params;
use abyss_db::{Db, NewFinding, NewFrame};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// Load address of the test executable.
pub const BASE: u64 = 0x40_0000;
/// Address of `add2` in it.
pub const ADD2: u64 = BASE + 120;

/// `int add2(int a, int b)`: push rbp; mov rbp, rsp; mov eax, edi; add eax, esi; pop rbp; ret
pub const ADD2_CODE: [u8; 11] = [0x55, 0x48, 0x89, 0xe5, 0x89, 0xf8, 0x01, 0xf0, 0x5d, 0xc3, 0x90];

pub const VEC_C: &str = "\
/* vector helpers */
#include \"demo.h\"
int add2(int a, int b)
{
    int sum = a;        // start
    sum += b;
    return sum;
}

double vec_dot(const struct vec *a, const struct vec *b)
{
    double sum = 0.0;
    for (unsigned i = 0; i < a->len; i++)
        sum += a->data[i] * b->data[i];
    return sum;
}
";

pub struct Fixture {
    pub dir: PathBuf,
    pub project: Project,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn unique_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("tui-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// A minimal x86-64 ELF executable: header, one loadable segment, `code` at [`ADD2`].
pub fn tiny_elf(code: &[u8]) -> Vec<u8> {
    let mut f: Vec<u8> = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    f.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    f.extend_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    f.extend_from_slice(&1u32.to_le_bytes());
    f.extend_from_slice(&ADD2.to_le_bytes()); // entry
    f.extend_from_slice(&64u64.to_le_bytes()); // program headers follow the ELF header
    f.extend_from_slice(&0u64.to_le_bytes()); // no section headers
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&64u16.to_le_bytes());
    f.extend_from_slice(&56u16.to_le_bytes());
    f.extend_from_slice(&1u16.to_le_bytes());
    f.extend_from_slice(&64u16.to_le_bytes());
    f.extend_from_slice(&0u16.to_le_bytes());
    f.extend_from_slice(&0u16.to_le_bytes());
    let size = (120 + code.len()) as u64;
    f.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    f.extend_from_slice(&5u32.to_le_bytes()); // R+X
    f.extend_from_slice(&0u64.to_le_bytes());
    f.extend_from_slice(&BASE.to_le_bytes());
    f.extend_from_slice(&BASE.to_le_bytes());
    f.extend_from_slice(&size.to_le_bytes());
    f.extend_from_slice(&size.to_le_bytes());
    f.extend_from_slice(&0x1000u64.to_le_bytes());
    assert_eq!(f.len(), 120);
    f.extend_from_slice(code);
    f
}

/// A project directory with `.abyss` but no report at all.
pub fn empty_project(tag: &str) -> Fixture {
    let dir = unique_dir(tag);
    std::fs::create_dir_all(dir.join(".abyss")).unwrap();
    let project = Project::find(Some(&dir)).unwrap();
    Fixture { dir, project }
}

impl Fixture {
    pub fn db(&self) -> Db {
        Db::open(&self.project.db_path()).unwrap()
    }

    pub fn exe(&self) -> PathBuf {
        self.dir.join(".abyss/variants/plain/build/demo")
    }

    pub fn path(&self, name: &str) -> String {
        self.dir.join(name).to_string_lossy().into_owned()
    }
}

/// The populated project: revision `r1`; variants `plain` (with the tiny executable),
/// `asan` (its binary is not on disk) and `lto` (no binary indexed); two findings with
/// stacks; three runs (one with probes, one sanitizer abort, one profile); remarks; structs.
pub fn project(tag: &str) -> Fixture {
    let fx = empty_project(tag);
    let root = &fx.dir;
    std::fs::write(root.join("vec.c"), VEC_C).unwrap();
    std::fs::write(root.join("demo.h"), "struct vec { double *data; unsigned len; };\n").unwrap();
    std::fs::create_dir_all(fx.exe().parent().unwrap()).unwrap();
    std::fs::write(fx.exe(), tiny_elf(&ADD2_CODE)).unwrap();
    let build_id = abyss_elf::Image::load(&fx.exe()).unwrap().build_id;

    let db = fx.db();
    let rev = db.ensure_revision("r1").unwrap();
    let plain = db.ensure_variant(rev, "plain", "plain", "x86_64", "-g").unwrap();
    let asan = db.ensure_variant(rev, "asan", "asan", "x86_64", "-g -fsanitize=address").unwrap();
    let _lto = db.ensure_variant(rev, "lto", "lto", "x86_64", "-g -flto").unwrap();
    // Keep "built" comfortably after the sources were written.
    db.conn.execute("UPDATE variant SET built_at = built_at + 3600", []).unwrap();
    let vec_c = db.file_id(&fx.path("vec.c")).unwrap();
    let demo_h = db.file_id(&fx.path("demo.h")).unwrap();
    let c = &db.conn;

    // Binaries and their functions.
    c.execute(
        "INSERT INTO binary(id, variant_id, build_id, path, arch, kind, is_static, is_pie, has_dwarf, text_size, indexed_at)
         VALUES (1, ?1, ?2, ?3, 'x86_64', 'exe', 0, 0, 1, 11, 100)",
        params![plain, build_id, fx.exe().to_string_lossy()],
    )
    .unwrap();
    c.execute(
        "INSERT INTO binary(id, variant_id, build_id, path, arch, kind, is_static, is_pie, has_dwarf, text_size, indexed_at)
         VALUES (2, ?1, 'feedface', ?2, 'x86_64', 'exe', 0, 0, 1, 11, 100)",
        params![asan, fx.path(".abyss/variants/asan/build/demo")],
    )
    .unwrap();
    for (id, binary, name, addr, size, file, line, frame) in [
        (1, 1, "add2", ADD2 as i64, 10i64, Some(vec_c), Some(3), Some(16)),
        (2, 1, "vec_dot", 0x50_0000, 64, Some(vec_c), Some(10), Some(8)),
        (3, 1, "memcpy", 0x60_0000, 32, None, None, None),
        (4, 2, "add2", 0x1000, 48, Some(vec_c), Some(3), Some(32)),
        (5, 2, "vec_dot", 0x2000, 200, Some(vec_c), Some(10), Some(64)),
    ] {
        c.execute(
            "INSERT INTO function(id, binary_id, name, display, addr, size, file_id, line, frame_size)
             VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![id, binary, name, addr, size, file, line, frame],
        )
        .unwrap();
    }
    for variant in [plain, asan] {
        for (name, line, end, sig, cx) in [
            ("add2", 3, 8, "int add2(int a, int b)", 1),
            ("vec_dot", 10, 16, "double vec_dot(const struct vec *a, const struct vec *b)", 2),
        ] {
            c.execute(
                "INSERT INTO src_function(variant_id, name, display, file_id, line, end_line, signature, is_static, is_inline, complexity)
                 VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7)",
                params![variant, name, vec_c, line, end, sig, cx],
            )
            .unwrap();
        }
    }
    // add2: prologue on line 4, then lines 5, 6, 7.
    for (lo, hi, line) in [(0u64, 4u64, 4), (4, 6, 5), (6, 8, 6), (8, 10, 7)] {
        c.execute(
            "INSERT INTO line(binary_id, addr, end_addr, file_id, line) VALUES (1, ?1, ?2, ?3, ?4)",
            params![(ADD2 + lo) as i64, (ADD2 + hi) as i64, vec_c, line],
        )
        .unwrap();
    }
    c.execute(
        "INSERT INTO variable(function_id, name, type, kind, location, decl_line) VALUES (1, 'a', 'int', 'param', 'reg rdi', 3)",
        [],
    )
    .unwrap();
    c.execute(
        "INSERT INTO call_edge(variant_id, source, caller, callee, kind, file_id, line) VALUES (?1, 'ast', 'vec_dot', 'add2', 'direct', ?2, 14)",
        params![plain, vec_c],
    )
    .unwrap();

    // Remarks and structs.
    for (kind, pass, name, function, line, message) in [
        ("missed", "loop-vectorize", "MissedDetails", "vec_dot", 13, "loop not vectorized"),
        ("missed", "inline", "NoDefinition", "add2", 6, "foo will not be inlined into add2"),
        ("passed", "licm", "Hoisted", "vec_dot", 14, "hoisting load"),
        ("analysis", "loop-vectorize", "CantReorderFPOps", "vec_dot", 14, "cannot prove it is safe to reorder floating-point operations"),
    ] {
        c.execute(
            "INSERT INTO remark(variant_id, kind, pass, name, function, file_id, line, col, message)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8)",
            params![plain, kind, pass, name, function, vec_c, line, message],
        )
        .unwrap();
    }
    c.execute(
        "INSERT INTO record(id, variant_id, name, kind, file_id, line, size, align, padding) VALUES
         (1, ?1, 'padded', 'struct', ?2, 1, 24, 8, 13), (2, ?1, 'tight', 'struct', ?2, 1, 8, 4, 0)",
        params![plain, demo_h],
    )
    .unwrap();
    for (record, idx, name, ty, offset, size) in [
        (1, 0, "tag", "char", 0, 8),
        (1, 1, "weight", "double", 64, 64),
        (1, 2, "id", "short", 128, 16),
        (2, 0, "x", "int", 0, 32),
        (2, 1, "y", "int", 32, 32),
    ] {
        c.execute(
            "INSERT INTO record_field(record_id, idx, name, type, offset_bits, size_bits) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![record, idx, name, ty, offset, size],
        )
        .unwrap();
    }

    // Runs: a plain run with probes, a sanitizer abort, a profile.
    for (id, variant, kind, status, exit, signal, out, err, note) in [
        (1, plain, "gdb", "exited", Some(0), None, "hello from run one\n", "", "full output in .abyss/runs/run-1"),
        (2, asan, "gdb", "sanitizer", None, Some("SIGABRT"), "", "==1==ERROR: AddressSanitizer\n", ""),
        (3, plain, "perf", "exited", Some(0), None, "", "", "perf cycles:u at 999 Hz"),
    ] {
        c.execute(
            "INSERT INTO run(id, variant_id, binary_id, kind, argv, cwd, started_at, duration_ms, status, exit_code, signal, stdout_tail, stderr_tail, note)
             VALUES (?1, ?2, 1, ?3, ?4, '/work', 1000, 42, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![id, variant, kind, format!("[\"{}\",\"dot\",\"100\"]", fx.exe().display()), status, exit, signal, out, err, note],
        )
        .unwrap();
    }
    c.execute("INSERT INTO probe(id, run_id, location, exprs, hits, truncated) VALUES (1, 1, 'vec.c:6', '[\"sum\",\"b\"]', 2, 0)", [])
        .unwrap();
    c.execute("INSERT INTO probe(id, run_id, location, exprs, hits, truncated) VALUES (2, 1, 'nosuch.c:1', '[\"x\"]', 0, 0)", [])
        .unwrap();
    c.execute("INSERT INTO probe_hit(probe_id, seq, thread, vals) VALUES (1, 1, 1, '[\"40\",\"2\"]'), (1, 2, 1, '[\"41\",\"<optimized out>\"]')", [])
        .unwrap();
    c.execute("INSERT INTO run_module(run_id, binary_id, path, base) VALUES (1, 1, ?1, 0)", params![fx.exe().to_string_lossy()]).unwrap();
    // Profile of run 3: 7 samples in add2 (at the `add`), 3 in vec_dot called from add2's caller.
    c.execute("INSERT INTO stack(id, hash, depth) VALUES (1, 'h1', 1), (2, 'h2', 1)", []).unwrap();
    c.execute(
        "INSERT INTO stack_frame(stack_id, idx, binary_id, addr, function_id, name) VALUES (1, 0, 1, ?1, 1, 'add2'), (2, 0, 1, ?2, 2, 'vec_dot')",
        params![(ADD2 + 6) as i64, 0x50_0004],
    )
    .unwrap();
    c.execute("INSERT INTO sample(run_id, stack_id, tid, count) VALUES (3, 1, 1, 7), (3, 2, 1, 3)", []).unwrap();

    // Findings: an analyzer path in the plain variant, a use-after-free from the asan run.
    let frame = |stack: &str, function: &str, line: i64, note: Option<&str>| NewFrame {
        stack: stack.into(),
        function: Some(function.into()),
        file: Some(fx.path("vec.c")),
        line: Some(line),
        addr: None,
        module: None,
        note: note.map(|n| n.to_string()),
    };
    db.add_finding(&NewFinding {
        facet: "static".into(),
        rule: "core.NullDereference".into(),
        severity: "warning".into(),
        message: "Dereference of null pointer (loaded from variable 'a')".into(),
        file: Some(fx.path("vec.c")),
        line: Some(5),
        col: Some(9),
        function: Some("add2".into()),
        variant_id: Some(plain),
        run_id: None,
        detail: None,
        frames: vec![
            frame("path", "vec_dot", 12, Some("Assuming 'i' is < field 'len'")),
            frame("path", "add2", 5, Some("Dereference of null pointer")),
        ],
    })
    .unwrap();
    let mut libc = frame("access", "__libc_start_main", 0, None);
    libc.file = None;
    libc.line = None;
    libc.module = Some("/usr/lib/libc.so.6".into());
    libc.addr = Some(0x7fff_0000);
    db.add_finding(&NewFinding {
        facet: "asan".into(),
        rule: "heap-use-after-free".into(),
        severity: "error".into(),
        message: "heap-use-after-free on address 0x602000000010; READ of size 8".into(),
        file: Some(fx.path("vec.c")),
        line: Some(14),
        col: Some(16),
        function: Some("vec_dot".into()),
        variant_id: Some(asan),
        run_id: Some(2),
        detail: Some(serde_json::json!({ "report": ["READ of size 8 at 0x602000000010 thread T0", "freed by thread T0 here:"] })),
        frames: vec![
            frame("access", "vec_dot", 14, None),
            frame("access", "add2", 6, None),
            libc,
            frame("freed", "vec_free_all", 7, None),
            frame("allocated", "vec_init_all", 5, None),
            frame("locals", "vec_dot", 14, Some("i = 3")),
            frame("locals", "vec_dot", 14, Some("sum = <optimized out>")),
        ],
    })
    .unwrap();
    drop(db);
    fx
}
