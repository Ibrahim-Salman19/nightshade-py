"""Command line: python -m nightshade {embed,detect} ...

  python -m nightshade embed  src/ --key "$NIGHTSHADE_KEY" --out marked/
  python -m nightshade detect suspect/ --key "$NIGHTSHADE_KEY"

detect pools every .py file under the path into one binomial test, so a whole
repository gives far stronger evidence than any single file.
"""
from __future__ import annotations

import argparse
import os
import sys

from .core import binom_pvalue, verdict
from .watermark import detect, embed


def _py_files(path: str):
    if os.path.isfile(path):
        yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("__pycache__", "venv", ".venv", "node_modules")]
        for f in sorted(files):
            if f.endswith(".py"):
                yield os.path.join(root, f)


def _key(args) -> str:
    key = args.key or os.environ.get("NIGHTSHADE_KEY")
    if not key:
        sys.exit("error: give --key or set NIGHTSHADE_KEY")
    return key


def cmd_embed(args):
    key = _key(args)
    base = args.path if os.path.isdir(args.path) else os.path.dirname(args.path)
    tot_sites = tot_set = 0
    for f in _py_files(args.path):
        src = open(f, encoding="utf-8").read()
        try:
            r = embed(src, key)
        except SyntaxError as e:
            print(f"skip  {f}: {e}")
            continue
        if not r["equivalent"]:
            print(f"skip  {f}: equivalence check failed, left unchanged")
            r["marked"] = src
        out = os.path.join(args.out, os.path.relpath(f, base)) if args.out else f
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(r["marked"])
        tot_sites += r["n_sites"]
        tot_set += r["n_set"]
        print(f"mark  {f}: {r['n_set']}/{r['n_sites']} sites set, {r['n_flipped']} edits, equivalent={r['equivalent']}")
    print(f"\n{tot_set}/{tot_sites} sites carry your key. Keep the key secret; you need it to prove ownership.")


def cmd_detect(args):
    key = _key(args)
    N = K = 0
    for f in _py_files(args.path):
        try:
            d = detect(open(f, encoding="utf-8").read(), key, with_control=False)
        except SyntaxError:
            continue
        N += d["n"]
        K += d["k"]
        if args.verbose:
            print(f"{d['k']:4d}/{d['n']:<4d} p={d['p']:.2e}  {f}")
    p = binom_pvalue(K, N)
    print(f"\nmatched {K}/{N} sites ({(K / N * 100 if N else 0):.1f}%), p = {p:.3e}")
    print(f"verdict: {verdict(p, N)}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="nightshade", description="Keyed provenance fingerprints for Python code.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("embed", help="fingerprint a file or directory")
    e.add_argument("path")
    e.add_argument("--key")
    e.add_argument("--out", help="output directory (default: rewrite in place)")
    e.set_defaults(fn=cmd_embed)
    d = sub.add_parser("detect", help="test a file or directory for your fingerprint")
    d.add_argument("path")
    d.add_argument("--key")
    d.add_argument("-v", "--verbose", action="store_true")
    d.set_defaults(fn=cmd_detect)
    args = ap.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
