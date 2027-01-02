"""Measure Nightshade-Py on CPython's own standard library.

    python3 eval/stdlib_sweep.py [number of modules]    # default 80

Marks each module and checks that it compiles, is equivalent, and keeps its mark
through a full reformat and through renaming every identifier. Then checks that
unmarked code is not flagged, with the detector as shipped and many unrelated keys.
"""

import ast
import os
import random
import sys
import warnings
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nightshade import Original, detect, embed
from nightshade.attacks import rename, sort_functions
from nightshade.core import key_bit
from nightshade.detection import _score_files, read_files
from nightshade.stats import binom_pvalue

KEY = "uet-2026-demo-key"
NULL_KEYS = 2000
KEYS_PER_JOB = 100
LIMITS = (0.05, 1e-3)


def modules(limit):
    paths = sorted(Path(os.__file__).parent.glob("*.py"))
    random.Random(0).shuffle(paths)
    for path in paths[:limit]:
        try:
            src = path.read_text(encoding="utf-8")
            ast.parse(src)
        except (SyntaxError, ValueError):
            continue
        yield path.name, src


def cell(r):
    order = r["order"]
    return f"{r['k']:3d}/{r['n']:<3d} {order['in_order']:3d}/{order['functions']:<3d} {r['p']:7.1e}"


def measure(module):
    """Mark one module, attack it and look for the mark again."""
    name, src = module
    total = Counter()
    r = embed(src, KEY)
    marked = r["marked"]
    compile(marked, name, "exec", dont_inherit=True)
    after = detect(ast.unparse(ast.parse(marked)), KEY, with_control=False)
    renamed = rename(marked)
    by_name = detect(renamed, KEY, with_control=False)
    original = Original([(name, src)])
    known = detect(renamed, KEY, with_control=False, original=original)
    moved = detect(sort_functions(renamed), KEY, with_control=False, original=original)
    total["files"] += 1
    total["sites"] += r["n_sites"]
    total["set"] += r["n_set"]
    total["functions moved"] += r["order"]["moved"]
    total["not equivalent"] += not r["equivalent"]
    total["sites after reformat"] += after["k"]
    total["functions to order"] += r["order"]["functions"]
    total["in order after reformat"] += after["order"]["in_order"]
    enough = bool(r["order"]["functions"] and after["detected"])
    total["detected after reformat"] += enough
    total["... then renamed"] += enough and by_name["detected"]
    total["... then renamed, with original"] += enough and known["detected"]
    total["... and functions sorted"] += enough and moved["detected"]
    return f"{name[:21]:22}{cell(after)}   {cell(by_name)}   {cell(known)}", total


def sweep(files, pool):
    total = Counter()
    print(
        f"\n{'':22}{'marked, reformatted':>23}   {'renamed':>23}   {'renamed, with original':>23}"
    )
    print(f"{'module':22}" + "   ".join([f"{'sites':>7} {'order':>7} {'p':>7}"] * 3))
    for line, counts in pool.map(measure, files):
        total.update(counts)
        print(line, flush=True)
    print()
    for what, n in total.items():
        print(f"  {what:32} {n}")


def try_keys(evidence, first, last):
    """Score unmarked code under unrelated keys: hits per file and for the whole tree."""
    single, tree = Counter(), Counter()
    for i in range(first, last):
        out, rows = _score_files(f"unrelated-{i}".encode(), evidence)
        for limit in LIMITS:
            single[limit] += sum(r["p"] < limit for r in rows)
            tree[limit] += out["p"] < limit
    return single, tree


def false_positives(files, pool):
    """How often unrelated keys reach a threshold on unmarked code."""
    marked = Original([(name, embed(src, KEY)["marked"]) for name, src in files])
    print(f"\nunmarked code, {NULL_KEYS} unrelated keys, share reaching p < 0.05 and p < 0.001:")
    for label, original in (("", None), (", marked copy as original", marked)):
        evidence = read_files(files, original)
        testable = sum(bool(f.votes(b"any key") or f.order) for f in evidence.found)
        starts = range(0, NULL_KEYS, KEYS_PER_JOB)
        jobs = [
            pool.submit(try_keys, evidence, i, min(i + KEYS_PER_JOB, NULL_KEYS)) for i in starts
        ]
        single, tree = (
            sum(hits, Counter()) for hits in zip(*(j.result() for j in jobs), strict=True)
        )
        report(f"one file at a time{label}", single, NULL_KEYS * testable)
        report(f"all files together{label}", tree, NULL_KEYS)
    naive = Counter()
    votes = [vote for f in read_files(files).found for vote in f.spelled]
    for i in range(NULL_KEYS):
        key = f"unrelated-{i}".encode()
        bits = {sid: key_bit(key, sid) for sid, _ in votes}
        p = binom_pvalue(sum(bits[sid] == bit for sid, bit in votes), len(votes))
        for limit in LIMITS:
            naive[limit] += p < limit
    report("if repeated ids counted as independent (not used)", naive, NULL_KEYS)


def report(label, hits, n):
    print(f"  {label:50} {hits[0.05] / n:7.3%}  {hits[1e-3] / n:7.3%}", flush=True)


def main():
    warnings.simplefilter("ignore")
    files = list(modules(int(sys.argv[1]) if len(sys.argv) > 1 else 80))
    print(f"Python {sys.version.split()[0]}, {len(files)} modules")
    with ProcessPoolExecutor() as pool:
        sweep(files, pool)
        false_positives(files, pool)


if __name__ == "__main__":
    main()
