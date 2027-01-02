-- abyss report schema. One source revision -> several build variants -> several runs.
--
-- Facts about a binary are keyed by address and belong to exactly one binary. Facts from
-- the compiler plugin, the static analyzer and optimization remarks belong to a variant and
-- are keyed by linkage name and source location, which is also how facts are joined
-- across variants (addresses differ between an ASan build and a plain build).

CREATE TABLE meta(
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE revision(
    id         INTEGER PRIMARY KEY,
    label      TEXT NOT NULL UNIQUE,      -- git commit (plus -dirty) or a user label
    created_at INTEGER NOT NULL
);

CREATE TABLE variant(
    id          INTEGER PRIMARY KEY,
    revision_id INTEGER NOT NULL REFERENCES revision(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,            -- spec as typed: plain, asan, lto@riscv64 ...
    kind        TEXT NOT NULL,            -- plain | asan | tsan | lto | cov
    target      TEXT NOT NULL,            -- x86_64 | riscv64
    flags       TEXT NOT NULL DEFAULT '', -- flags abyss added to every compile
    built_at    INTEGER,
    UNIQUE(revision_id, name)
);

CREATE TABLE file(
    id   INTEGER PRIMARY KEY,
    path TEXT NOT NULL UNIQUE             -- absolute, lexically normalized
);

-- ---------------------------------------------------------------- binaries (by address)

CREATE TABLE binary(
    id         INTEGER PRIMARY KEY,
    variant_id INTEGER REFERENCES variant(id) ON DELETE CASCADE, -- NULL: system library
    build_id   TEXT NOT NULL,
    path       TEXT NOT NULL,
    arch       TEXT NOT NULL,
    kind       TEXT NOT NULL,             -- exe | dso
    is_static  INTEGER NOT NULL,
    is_pie     INTEGER NOT NULL,
    has_dwarf  INTEGER NOT NULL,
    text_size  INTEGER NOT NULL DEFAULT 0,
    indexed_at INTEGER NOT NULL
);
CREATE INDEX binary_build_id ON binary(build_id);
CREATE INDEX binary_variant ON binary(variant_id, path);

CREATE TABLE function(
    id         INTEGER PRIMARY KEY,
    binary_id  INTEGER NOT NULL REFERENCES binary(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,             -- linkage (mangled) name
    display    TEXT NOT NULL,             -- demangled
    addr       INTEGER NOT NULL,
    size       INTEGER NOT NULL,
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER,
    frame_size INTEGER,                   -- bytes of stack, from .stack_sizes
    is_local   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX function_binary_addr ON function(binary_id, addr);
CREATE INDEX function_name ON function(name);
CREATE INDEX function_display ON function(display);

-- Line table: [addr, end_addr) was generated from file:line.
CREATE TABLE line(
    binary_id INTEGER NOT NULL REFERENCES binary(id) ON DELETE CASCADE,
    addr      INTEGER NOT NULL,
    end_addr  INTEGER NOT NULL,
    file_id   INTEGER NOT NULL REFERENCES file(id),
    line      INTEGER NOT NULL,
    col       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX line_binary_addr ON line(binary_id, addr);
CREATE INDEX line_file_line ON line(file_id, line);

-- Code of `callee` that the compiler inlined into function_id at call_file:call_line.
CREATE TABLE inline_site(
    binary_id    INTEGER NOT NULL REFERENCES binary(id) ON DELETE CASCADE,
    function_id  INTEGER NOT NULL REFERENCES function(id) ON DELETE CASCADE,
    callee       TEXT NOT NULL,
    low          INTEGER NOT NULL,
    high         INTEGER NOT NULL,
    call_file_id INTEGER REFERENCES file(id),
    call_line    INTEGER,
    depth        INTEGER NOT NULL
);
CREATE INDEX inline_site_function ON inline_site(function_id);

CREATE TABLE variable(
    function_id INTEGER NOT NULL REFERENCES function(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL,
    kind        TEXT NOT NULL,            -- param | local
    location    TEXT NOT NULL,            -- e.g. "fp-24", "reg a0", "optimized out"
    decl_line   INTEGER
);
CREATE INDEX variable_function ON variable(function_id);

-- ------------------------------------------------- compiler facts (by name and location)

-- Functions as written in the source (clang AST).
CREATE TABLE src_function(
    id         INTEGER PRIMARY KEY,
    variant_id INTEGER NOT NULL REFERENCES variant(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,             -- linkage name
    display    TEXT NOT NULL,
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER,
    end_line   INTEGER,
    signature  TEXT NOT NULL,
    is_static  INTEGER NOT NULL,
    is_inline  INTEGER NOT NULL,
    complexity INTEGER NOT NULL           -- decision points + 1
);
CREATE INDEX src_function_name ON src_function(variant_id, name);
CREATE INDEX src_function_file ON src_function(file_id, line);

-- Functions as they exist after optimization (LLVM IR), per phase.
-- phase = compile: one translation unit; lto: the whole program at link time.
CREATE TABLE ir_function(
    variant_id     INTEGER NOT NULL REFERENCES variant(id) ON DELETE CASCADE,
    phase          TEXT NOT NULL,
    name           TEXT NOT NULL,
    file_id        INTEGER REFERENCES file(id),
    line           INTEGER,
    insts          INTEGER NOT NULL,
    blocks         INTEGER NOT NULL,
    loops          INTEGER NOT NULL,
    max_loop_depth INTEGER NOT NULL,
    allocas        INTEGER NOT NULL,
    alloca_bytes   INTEGER NOT NULL,
    loads          INTEGER NOT NULL,
    stores         INTEGER NOT NULL,
    calls          INTEGER NOT NULL,
    indirect_calls INTEGER NOT NULL,
    attrs          TEXT NOT NULL DEFAULT ''
);
CREATE INDEX ir_function_name ON ir_function(variant_id, name);

-- source = ast: calls as written. ir-compile / ir-lto: calls that survive optimization.
CREATE TABLE call_edge(
    variant_id INTEGER NOT NULL REFERENCES variant(id) ON DELETE CASCADE,
    source     TEXT NOT NULL,
    caller     TEXT NOT NULL,
    callee     TEXT,                      -- NULL for an indirect call
    kind       TEXT NOT NULL,             -- direct | indirect | virtual
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER
);
CREATE INDEX call_edge_caller ON call_edge(variant_id, caller);
CREATE INDEX call_edge_callee ON call_edge(variant_id, callee);

CREATE TABLE inlined_call(
    variant_id INTEGER NOT NULL REFERENCES variant(id) ON DELETE CASCADE,
    phase      TEXT NOT NULL,
    caller     TEXT NOT NULL,
    callee     TEXT NOT NULL,
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER
);
CREATE INDEX inlined_call_caller ON inlined_call(variant_id, caller);
CREATE INDEX inlined_call_callee ON inlined_call(variant_id, callee);

CREATE TABLE src_loop(
    variant_id INTEGER NOT NULL REFERENCES variant(id) ON DELETE CASCADE,
    phase      TEXT NOT NULL,
    function   TEXT NOT NULL,
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER,
    depth      INTEGER NOT NULL,
    blocks     INTEGER NOT NULL,
    inlined    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX src_loop_function ON src_loop(variant_id, function);

CREATE TABLE record(
    id         INTEGER PRIMARY KEY,
    variant_id INTEGER NOT NULL REFERENCES variant(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    kind       TEXT NOT NULL,             -- struct | class | union
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER,
    size       INTEGER NOT NULL,
    align      INTEGER NOT NULL,
    padding    INTEGER                    -- bytes lost to padding; NULL when not computed
);
CREATE INDEX record_name ON record(variant_id, name);

CREATE TABLE record_field(
    record_id   INTEGER NOT NULL REFERENCES record(id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL,
    offset_bits INTEGER NOT NULL,
    size_bits   INTEGER NOT NULL
);
CREATE INDEX record_field_record ON record_field(record_id);

CREATE TABLE global_var(
    variant_id INTEGER NOT NULL REFERENCES variant(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    display    TEXT NOT NULL,
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER,
    type       TEXT NOT NULL,
    size       INTEGER NOT NULL,
    is_static  INTEGER NOT NULL,
    is_const   INTEGER NOT NULL
);

-- Optimization remarks (-fsave-optimization-record).
CREATE TABLE remark(
    variant_id INTEGER NOT NULL REFERENCES variant(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,             -- passed | missed | analysis
    pass       TEXT NOT NULL,
    name       TEXT NOT NULL,
    function   TEXT NOT NULL,
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER,
    col        INTEGER,
    message    TEXT NOT NULL
);
CREATE INDEX remark_function ON remark(variant_id, function);
CREATE INDEX remark_location ON remark(file_id, line);

-- ------------------------------------------------------------------------------- runs

CREATE TABLE run(
    id          INTEGER PRIMARY KEY,
    variant_id  INTEGER REFERENCES variant(id) ON DELETE CASCADE,
    binary_id   INTEGER REFERENCES binary(id) ON DELETE SET NULL,
    build_id    TEXT,
    kind        TEXT NOT NULL,            -- gdb | perf
    argv        TEXT NOT NULL,            -- JSON array
    cwd         TEXT,
    started_at  INTEGER NOT NULL,
    duration_ms INTEGER,
    status      TEXT NOT NULL,            -- running | exited | signaled | sanitizer | timeout | error
                                          -- | stopped (served, then ended when asked)
                                          -- | attached (profile of a process abyss did not start)
    exit_code   INTEGER,
    signal      TEXT,
    stdout_tail TEXT,
    stderr_tail TEXT,
    note        TEXT
);

-- Every module loaded during a run, so an address seen at run time maps to one binary.
CREATE TABLE run_module(
    run_id    INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    binary_id INTEGER REFERENCES binary(id) ON DELETE SET NULL,
    path      TEXT NOT NULL,
    base      INTEGER NOT NULL            -- run-time address minus address in the file
);
CREATE INDEX run_module_run ON run_module(run_id);

CREATE TABLE probe(
    id        INTEGER PRIMARY KEY,
    run_id    INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    location  TEXT NOT NULL,              -- file:line or function
    exprs     TEXT NOT NULL,              -- JSON array of expressions
    hits      INTEGER NOT NULL DEFAULT 0,
    truncated INTEGER NOT NULL DEFAULT 0  -- 1 when the hit limit stopped recording
);

CREATE TABLE probe_hit(
    probe_id INTEGER NOT NULL REFERENCES probe(id) ON DELETE CASCADE,
    seq      INTEGER NOT NULL,
    thread   INTEGER NOT NULL,
    vals     TEXT NOT NULL                -- JSON array, one string per expression
);
CREATE INDEX probe_hit_probe ON probe_hit(probe_id, seq);

-- --------------------------------------------------------------------------- findings

-- One row per defect report, whatever found it. facet says who: the static analyzer,
-- a sanitizer at run time, or a crash/hang observed under GDB.
CREATE TABLE finding(
    id          INTEGER PRIMARY KEY,
    facet       TEXT NOT NULL,            -- static | asan | ubsan | tsan | crash | hang
    rule        TEXT NOT NULL,            -- core.NullDereference, heap-buffer-overflow, SIGSEGV ...
    severity    TEXT NOT NULL,            -- error | warning | note
    message     TEXT NOT NULL,
    file_id     INTEGER REFERENCES file(id),
    line        INTEGER,
    col         INTEGER,
    function    TEXT,
    variant_id  INTEGER REFERENCES variant(id) ON DELETE CASCADE,
    run_id      INTEGER REFERENCES run(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,            -- facet|rule|file|line|function, for deduplication
    detail      TEXT                      -- JSON, facet specific
);
CREATE INDEX finding_location ON finding(file_id, line);
CREATE INDEX finding_function ON finding(function);
CREATE INDEX finding_variant ON finding(variant_id, facet);

-- Stacks and paths attached to a finding. stack names the role: "access", "allocated",
-- "freed", "path" (analyzer), "crash", "locals" ...
CREATE TABLE finding_frame(
    finding_id INTEGER NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    stack      TEXT NOT NULL,
    idx        INTEGER NOT NULL,
    function   TEXT,
    file_id    INTEGER REFERENCES file(id),
    line       INTEGER,
    addr       INTEGER,
    module     TEXT,
    note       TEXT
);
CREATE INDEX finding_frame_finding ON finding_frame(finding_id, stack, idx);

-- ---------------------------------------------------------------------------- profile

-- Call stacks are stored once and referenced by samples. idx 0 is the leaf.
CREATE TABLE stack(
    id    INTEGER PRIMARY KEY,
    hash  TEXT NOT NULL UNIQUE,
    depth INTEGER NOT NULL
);

CREATE TABLE stack_frame(
    stack_id    INTEGER NOT NULL REFERENCES stack(id) ON DELETE CASCADE,
    idx         INTEGER NOT NULL,
    binary_id   INTEGER REFERENCES binary(id) ON DELETE SET NULL,
    addr        INTEGER NOT NULL,         -- address in the file, not the run-time address
    function_id INTEGER REFERENCES function(id) ON DELETE SET NULL,
    name        TEXT NOT NULL,            -- function name, or [module] when unresolved
    PRIMARY KEY(stack_id, idx)
) WITHOUT ROWID;
CREATE INDEX stack_frame_name ON stack_frame(name);

CREATE TABLE sample(
    run_id   INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    stack_id INTEGER NOT NULL REFERENCES stack(id),
    tid      INTEGER NOT NULL,
    count    INTEGER NOT NULL,
    PRIMARY KEY(run_id, stack_id, tid)
) WITHOUT ROWID;
