#!/usr/bin/env python3
"""Does marking add type errors to typed packages?

    python3 eval/type_check.py [--keys N] PACKAGE...

PACKAGE is a directory of Python files, or the name of an installed package. Each
is marked with N keys, and mypy checks the plain and every marked copy. An error
counts as new if its text occurs more often in that file than before. mypy must
be installed.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nightshade import embed

MYPY = [
    *(sys.executable, "-m", "mypy", "--no-error-summary", "--no-site-packages"),
    *("--ignore-missing-imports", "--check-untyped-defs", "--follow-imports=silent"),
]


def find(package: str) -> Path:
    if Path(package).is_dir():
        return Path(package).resolve()
    spec = importlib.util.find_spec(package)
    if not spec or not spec.submodule_search_locations:
        sys.exit(f"no such package: {package}")
    return Path(spec.submodule_search_locations[0])


def errors(root: Path, package: str) -> Counter[tuple[str, str]]:
    elsewhere = root / "empty"  # so that Python does not import the copy instead of mypy
    elsewhere.mkdir()
    command = [*MYPY, f"--cache-dir={root / 'cache'}", "-p", package]
    env = {**os.environ, "MYPYPATH": str(root)}
    done = subprocess.run(command, cwd=elsewhere, env=env, capture_output=True, text=True)
    if done.returncode not in (0, 1):
        raise RuntimeError(f"mypy failed on {package}: {done.stdout[-500:]}{done.stderr[-500:]}")
    found = re.findall(r"^(?:.*?/)?(" + package + r"/.*?):\d+: error: (.*)$", done.stdout, re.M)
    return Counter((file, re.sub(r"\bline \d+", "line", text)) for file, text in found)


def check(source: Path, key: int) -> tuple[int, int, int, Counter[tuple[str, str]]]:
    """Files, sites, functions moved and errors of a copy. Key 0 leaves it unmarked."""
    files = sites = moved = 0
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / source.name
        skip = shutil.ignore_patterns("*.so", "__pycache__", "typeshed")
        shutil.copytree(source, copy, ignore=skip)
        for path in copy.rglob("*.py") if key else ():
            result = embed(path.read_text(encoding="utf-8"), f"type-check-{key}")
            path.write_text(result["marked"], encoding="utf-8")
            files += 1
            sites += result["n_sites"]
            moved += result["order"]["moved"]
        return files, sites, moved, errors(Path(tmp), source.name)


def main() -> None:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    ap.add_argument("--keys", type=int, default=5)
    ap.add_argument("packages", nargs="+")
    args = ap.parse_args()

    sources = [find(p) for p in args.packages]
    jobs = [(s, k) for s in sources for k in range(args.keys + 1)]
    with ProcessPoolExecutor() as pool:
        results = dict(zip(jobs, pool.map(check, *zip(*jobs, strict=True)), strict=True))
    print(f"{'package':14} files  sites  moved  errors  new errors with each key")
    for source in sources:
        before = results[source, 0][3]
        new = [results[source, k][3] - before for k in range(1, args.keys + 1)]
        files, sites, moved, _ = results[source, 1]
        counts = " ".join(str(c.total()) for c in new)
        print(f"{source.name:14} {files:5} {sites:6} {moved:6} {before.total():7}  {counts}")
        for (file, text), n in sum(new, Counter()).most_common(5):
            print(f"    {n}x {file}: {text}")


if __name__ == "__main__":
    main()
