"""Measure Nightshade-Py on CPython's own standard library.

    python3 eval/stdlib_sweep.py [number of modules]    # default 80

Marks each module and checks that it compiles, is equivalent, and keeps its
bits through a full reformat. Then checks that unmarked code is not flagged:
file by file, and with all files pooled, under many unrelated keys.
"""

import ast
import os
import random
import sys
import time
import warnings
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nightshade import detect, embed
from nightshade.core import active, collect_sites, key_bit
from nightshade.stats import binom_pvalue, combine, majority_votes

KEY = "uet-2026-demo-key"
NULL_KEYS = 2000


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


def sweep(files):
    total = Counter()
    for name, src in files:
        start = time.perf_counter()
        r = embed(src, KEY)
        seconds = time.perf_counter() - start
        compile(r["marked"], name, "exec", dont_inherit=True)
        after = detect(ast.unparse(ast.parse(r["marked"])), KEY, with_control=False)
        total["files"] += 1
        total["sites"] += r["n_sites"]
        total["set"] += r["n_set"]
        total["not equivalent"] += not r["equivalent"]
        total["survived reformat"] += after["k"]
        print(
            f"{name:28s} set {r['n_set']:4d}/{r['n_sites']:<4d} {seconds:5.2f}s  "
            f"after reformat {after['k']:4d}/{after['n']:<4d} p={after['p']:.1e}"
        )
    print("\nmarked:", dict(total), f"({total['set'] / total['sites']:.1%} of sites set)")


def false_positives(files):
    """How often unrelated keys reach a threshold on unmarked code."""
    evidence = [[(s.sid, s.bit) for s in active(collect_sites(ast.parse(src)))] for _, src in files]
    evidence = [e for e in evidence if e]
    votes = majority_votes(evidence)
    single, tree, naive = Counter(), Counter(), Counter()
    for i in range(NULL_KEYS):
        key = f"unrelated-{i}".encode()
        bits = {sid: key_bit(key, sid) for e in evidence for sid, _ in e}
        ks = [sum(bits[sid] == bit for sid, bit in e) for e in evidence]
        ps = [binom_pvalue(k, len(e)) for k, e in zip(ks, evidence, strict=True)]
        pooled = binom_pvalue(sum(bits[sid] == bit for sid, bit in votes), len(votes))
        for limit in (0.05, 1e-3):
            single[limit] += sum(p < limit for p in ps)
            tree[limit] += combine(pooled, ps) < limit
            naive[limit] += binom_pvalue(sum(ks), sum(map(len, evidence))) < limit
    n_single = NULL_KEYS * len(evidence)
    print(f"\nunmarked code, {NULL_KEYS} unrelated keys, share reaching p < 0.05 and p < 0.001:")
    print(
        f"  one file at a time       {single[0.05] / n_single:7.3%}  {single[1e-3] / n_single:7.3%}"
    )
    print(
        f"  all files, as reported   {tree[0.05] / NULL_KEYS:7.3%}  {tree[1e-3] / NULL_KEYS:7.3%}"
    )
    print(
        f"  all files, naive count   {naive[0.05] / NULL_KEYS:7.3%}  {naive[1e-3] / NULL_KEYS:7.3%}"
        "  (not used: repeated ids are not independent)"
    )


def main():
    warnings.simplefilter("ignore")
    files = list(modules(int(sys.argv[1]) if len(sys.argv) > 1 else 80))
    print(f"Python {sys.version.split()[0]}, {len(files)} modules")
    sweep(files)
    false_positives(files)


if __name__ == "__main__":
    main()
