#!/usr/bin/env python3
"""Measure the decompiler, and check it against another one.

  cargo run --release -p abyss-elf --example decsurvey -- <elf>... > ours.jsonl
  tools/decomp-compare.py totals ours.jsonl
  tools/decomp-compare.py diff before.jsonl after.jsonl            what a change did
  tools/decomp-compare.py reference ours.jsonl ref.jsonl           decompile the same functions with Ghidra
  tools/decomp-compare.py compare ours.jsonl ref.jsonl [--worst N]

`decsurvey` writes one JSON line per function of the given ELF files: size, time,
warnings, the number of gotos left and the pseudo-C itself. `reference` runs the Ghidra
decompiler over the same functions, by address, through radare2 and its r2ghidra plugin
(`r2` must be on PATH); nothing of it is used by abyss itself. `compare` puts the two side
by side, function by function. `--worst N` prints the N smallest functions for which the
reference needs no goto and abyss does, with both outputs: the cases to learn from.

What is compared is structure (gotos, lines), not meaning. Whether the pseudo-C computes
the right thing is what `cargo test -p abyss-decomp` checks, by running it.
"""
import collections
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tempfile
import time


def load(path):
    with open(path) as f:
        return [json.loads(line) for line in f]


def key(row):
    return (row["bin"], row["addr"])


def is_user_code(row):
    """Functions of the project itself: debug info, a plain or lto variant, no runtime."""
    in_variant = "/variants/plain" in row["bin"] or "/variants/lto" in row["bin"]
    return row["info"] and in_variant and not row["fn"].startswith(("__", "std::", "operator", "_"))


def lines_of(text):
    return text.count("\n") + 1


def totals(rows):
    t = collections.Counter()
    for r in rows:
        t["functions"] += 1
        t["functions with gotos"] += r["gotos"] > 0
        t["gotos"] += r["gotos"]
        t["lines"] += lines_of(r["text"])
        t["functions with warnings"] += bool(r["warnings"])
        t["instructions without semantics"] += r["unlifted"]
        t["fell back to a listing"] += any(("listing" in w or "panic" in w) for w in r["warnings"])
        t["milliseconds"] += r["us"] / 1000
    return t


ROWS = ("functions", "functions with gotos", "gotos", "lines", "functions with warnings",
        "instructions without semantics", "fell back to a listing", "milliseconds")


def cmd_totals(path):
    rows = load(path)
    everything, user = totals(rows), totals([r for r in rows if is_user_code(r)])
    print(f"{'':32} {'all':>9} {'user code':>10}")
    for name in ROWS:
        print(f"{name:32} {everything[name]:9.0f} {user[name]:10.0f}")
    kinds = collections.Counter()
    for r in rows:
        for w in r["warnings"]:
            kinds[re.sub(r"register \w+", "register R", re.sub(r"0x[0-9a-f]+|\b\d+\b", "N", w))[:70]] += 1
    print("\nwarnings by kind:")
    for kind, count in kinds.most_common(8):
        print(f"  {count:7}  {kind}")


def cmd_diff(before_path, after_path):
    before, after = load(before_path), load(after_path)
    print(f"{'':32} {'before':>9} {'after':>9}   {'user code:':>11} {'before':>7} {'after':>7}")
    tb, ta = totals(before), totals(after)
    ub, ua = totals([r for r in before if is_user_code(r)]), totals([r for r in after if is_user_code(r)])
    for name in ROWS:
        print(f"{name:32} {tb[name]:9.0f} {ta[name]:9.0f}   {'':11} {ub[name]:7.0f} {ua[name]:7.0f}")
    old = {key(r): r for r in before}
    both = [(r, old[key(r)]) for r in after if key(r) in old]
    worse = sorted(((r["gotos"] - b["gotos"], r) for r, b in both if r["gotos"] > b["gotos"]), key=lambda x: -x[0])
    print(f"\nfunctions with fewer gotos: {sum(r['gotos'] < b['gotos'] for r, b in both)}; with more: {len(worse)}")
    for extra, r in worse[:8]:
        print(f"  +{extra} gotos: {r['fn'][:64]} ({r['insns']} instructions, {os.path.basename(r['bin'])})")


def reference_binary(path, addrs, workdir):
    script = os.path.join(workdir, re.sub(r"[^A-Za-z0-9]", "_", path)[-120:] + ".r2")
    with open(script, "w") as f:
        f.write("e scr.color=0\ne scr.interactive=false\naa\n")
        for a in addrs:
            # '@' starts an iterator in radare2's command language: none in the markers.
            f.write(f"?e ====FN {a}\naf @ {a:#x}\npdg @ {a:#x}\n")
        f.write("?e ====END\n")
    started = time.time()
    try:
        done = subprocess.run(["r2", "-q", "-e", "bin.relocs.apply=true", "-e", "scr.color=0", "-i", script, path],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=7200)
        out = done.stdout
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
    rows, current, buf = [], None, []

    def flush():
        if current is not None:
            text = "\n".join(buf).strip()
            rows.append({"bin": path, "addr": current, "text": text, "gotos": len(re.findall(r"\bgoto\b", text)),
                         "lines": sum(1 for line in text.split("\n") if line.strip()), "failed": "{" not in text})

    for line in out.split("\n"):
        if line.startswith("====FN "):
            flush()
            current, buf = int(line.split()[1]), []
        elif line.startswith("====END"):
            flush()
            current = None
        elif current is not None:
            buf.append(line)
    flush()
    return path, rows, time.time() - started


def cmd_reference(survey_path, out_path):
    by_bin = collections.defaultdict(list)
    for r in load(survey_path):
        by_bin[r["bin"]].append(r["addr"])
    with tempfile.TemporaryDirectory(prefix="decomp-reference-") as work, open(out_path, "w") as out, \
            concurrent.futures.ThreadPoolExecutor(max_workers=min(12, max(1, len(by_bin)))) as pool:
        total = 0
        for path, rows, took in pool.map(lambda item: reference_binary(item[0], item[1], work), by_bin.items()):
            for r in rows:
                out.write(json.dumps(r) + "\n")
            total += len(rows)
            missing = sum(r["failed"] for r in rows)
            print(f"{os.path.basename(path):14} {len(rows):6} functions in {took:6.1f}s ({missing} without output)", file=sys.stderr)
    print(f"{total} functions", file=sys.stderr)


def cmd_compare(ours_path, ref_path, worst):
    ref = {key(r): r for r in load(ref_path)}
    pairs = [(o, ref[key(o)]) for o in load(ours_path) if key(o) in ref and not ref[key(o)]["failed"]]

    def row(name, ps):
        if not ps:
            return
        print(f"{name:26} {len(ps):6} | {sum(g['gotos'] for o, g in ps):7} {sum(o['gotos'] for o, g in ps):7}"
              f" | {sum(g['gotos'] > 0 for o, g in ps):6} {sum(o['gotos'] > 0 for o, g in ps):6}"
              f" | {sum(o['gotos'] == 0 and g['gotos'] > 0 for o, g in ps):6} {sum(o['gotos'] > 0 and g['gotos'] == 0 for o, g in ps):6}"
              f" | {sum(g['lines'] for o, g in ps):8} {sum(lines_of(o['text']) for o, g in ps):8}")

    print(f"{'':26} {'':6} | {'gotos':^15} | {'fns with gotos':^13} | {'only one has':^13} | {'lines':^17}")
    print(f"{'':26} {'fns':>6} | {'ref':>7} {'abyss':>7} | {'ref':>6} {'abyss':>6} | {'ref':>6} {'abyss':>6} | {'ref':>8} {'abyss':>8}")
    row("all", pairs)
    row("user code", [p for p in pairs if is_user_code(p[0])])
    for arch in sorted({o["arch"] for o, _ in pairs}):
        row(arch, [p for p in pairs if p[0]["arch"] == arch])
    for lo, hi in ((1, 30), (31, 100), (101, 300), (301, None)):
        row(f"{lo}-{hi or ''} instructions", [p for p in pairs if lo <= p[0]["insns"] and (hi is None or p[0]["insns"] <= hi)])
    if worst:
        seen = set()
        for o, g in sorted((p for p in pairs if p[1]["gotos"] == 0 and p[0]["gotos"] > 0), key=lambda p: p[0]["insns"]):
            if o["fn"] in seen:
                continue
            seen.add(o["fn"])
            if len(seen) > worst:
                break
            print(f"\n######## {o['fn'][:70]} ({o['arch']}, {o['insns']} instructions, {os.path.basename(o['bin'])}):"
                  f" reference 0 gotos, abyss {o['gotos']}")
            print("--- abyss:\n" + o["text"][:2500])
            print("--- reference:\n" + g["text"][:2500])


def main(argv):
    if len(argv) >= 2 and argv[0] == "totals":
        cmd_totals(argv[1])
    elif len(argv) >= 3 and argv[0] == "diff":
        cmd_diff(argv[1], argv[2])
    elif len(argv) >= 3 and argv[0] == "reference":
        cmd_reference(argv[1], argv[2])
    elif len(argv) >= 3 and argv[0] == "compare":
        worst = int(argv[argv.index("--worst") + 1]) if "--worst" in argv else 0
        cmd_compare(argv[1], argv[2], worst)
    else:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
