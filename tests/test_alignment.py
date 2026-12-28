"""Comparing sites with those of the original, wherever its functions ended up."""

import argparse
import dataclasses
import random
import shlex
import textwrap
from collections import Counter
from pathlib import Path

import pytest

from nightshade import Original, detect, detect_many, embed
from nightshade.alignment import Survey
from nightshade.attacks import rename, sort_functions
from nightshade.cli import main
from nightshade.core import collect_sites, key_bit
from nightshade.detection import read_files
from nightshade.matching import _functions, _paths, _places
from nightshade.stats import binom_pvalue
from nightshade.text import read
from nightshade.watermark import _set_order

ROOT = Path(__file__).resolve().parent.parent
KEY = "a-key-for-the-alignment-tests"
PROGRAMS = [
    *(ROOT / "samples/demo.py", *sorted((ROOT / "eval/samples").glob("*.py"))),
    *(Path(m.__file__) for m in (argparse, dataclasses, random, shlex, textwrap)),
]
# Regions inside regions, functions without sites, and functions that cannot move.
NESTED = """
def a():
    class Local:
        def x(self): return
        def y(self):
            pass
        def z(self): return None
    def inner(): return
    return Local

def b(): pass

def tied(x=b): return

def c():
    return

if a:
    x = []
else:
    def d(): return
    def e(): return None

class K:
    n = {}
    def m(self): return
    @property
    def p(self): return
    def q(self): return None
    def r(self): self.z = []

def f(): return None
def g(): x = []; return
"""
SOURCES = [path.read_text(encoding="utf-8") for path in PROGRAMS] + [NESTED]
NAMES = [path.stem for path in PROGRAMS] + ["nested"]


def ids_by_function(tree):
    """Site ids as detection reads them, by the path of the function they are in."""
    sites = collect_sites(tree)
    functions, paths = _functions(tree), _paths(tree)
    inside, outside = _places(Survey(tree), functions)
    out = {"": sorted(sites[n].sid for ns in outside.values() for n in ns)}
    for fn, places in zip(functions, inside, strict=True):
        out[paths[id(fn)], fn.lineno if fn.name == "x" else 0] = sorted(
            sites[n].sid for ns in places.values() for n in ns
        )
    return out


@pytest.mark.parametrize("source", SOURCES, ids=NAMES)
def test_layout_gives_the_ids_of_the_marked_copy(source):
    """The same ids as sorting the functions for real and reading the result."""
    original = Original([("a.py", source)])
    (layout,) = original._layouts
    src, tree = read(source)
    functions, paths = _functions(tree), _paths(tree)
    single = {p for p, n in Counter(paths[id(fn)] for fn in functions).items() if n == 1}
    for i in range(12):
        key = f"key-{i}".encode()
        real = ids_by_function(_set_order(src, tree, key)[1])
        numbers = layout.numbers(key)
        assert layout.numbers(key) is numbers
        for known in original.functions:
            if known.path in single and known.name != "x":
                ours = sorted(
                    f"{shape}|{numbers[n]}" for shape, ns in known.sites.items() for n in ns
                )
                assert ours == real[known.path, 0]
        assert len({*zip(layout.bases, numbers, strict=True)}) == len(numbers)


@pytest.mark.parametrize("source", SOURCES, ids=NAMES)
def test_an_intact_copy_keeps_all_its_evidence(source):
    marked = embed(source, KEY)["marked"]
    plain = detect(marked, KEY, with_control=False)
    known = detect(marked, KEY, with_control=False, original=Original([("a.py", source)]))
    assert known["n"] >= 0.95 * plain["n"]
    assert known["n"] - known["k"] <= plain["n"] - plain["k"] + 1
    assert len(known["sites"]) == known["n"]
    assert sum(s["match"] for s in known["sites"]) == known["k"]


@pytest.mark.parametrize("source", SOURCES[:3], ids=NAMES[:3])
def test_moving_functions_does_not_hide_the_sites(source):
    marked = embed(source, KEY)["marked"]
    moved = sort_functions(rename(marked))
    original = Original([("a.py", source)])
    before = detect(marked, KEY, with_control=False, original=original)
    after = detect(moved, KEY, with_control=False, original=original)
    assert after["n"] >= 0.9 * before["n"]
    assert after["n"] - after["k"] <= before["n"] - before["k"] + 1
    assert after["detected"]


@pytest.mark.parametrize("source", SOURCES[:3], ids=NAMES[:3])
def test_code_added_by_a_rewrite_is_left_out(source):
    marked = embed(source, KEY)["marked"]
    noise = "\n\n".join(
        f"def extra_{i}(q, z):\n    if q[{i}] > z:\n        return []\n    return"
        for i in range(30)
    )
    original = Original([("a.py", source)])
    grown = marked + "\n\n" + noise + "\n"
    plain = detect(grown, KEY, with_control=False)
    known = detect(grown, KEY, with_control=False, original=original)
    assert plain["n"] - plain["k"] > 20
    assert known["n"] - known["k"] <= 5


@pytest.mark.parametrize("source", SOURCES[:3], ids=NAMES[:3])
def test_unrelated_keys_stay_at_chance(source):
    """Whichever version serves as the original, and wherever the functions stand."""
    marked = embed(source, KEY)["marked"]
    for compare_with in (source, marked):
        for code in (rename(source), sort_functions(source), marked):
            found = read_files([("a.py", code)], Original([("a.py", compare_with)])).pooled
            ps, matches, total = [], 0, 0
            for i in range(1500):
                key = f"unrelated-key-{i}".encode()
                votes = found.votes(key)
                assert len({sid for sid, _ in votes}) == len(votes) >= 15
                k = sum(key_bit(key, sid) == bit for sid, bit in votes)
                ps.append(binom_pvalue(k, len(votes)))
                matches, total = matches + k, total + len(votes)
            assert 0.48 < matches / total < 0.52
            assert sum(p < 0.05 for p in ps) <= 105  # at most 75 expected, deviation 8.4
            assert sum(p < 0.001 for p in ps) <= 7  # at most 1.5 expected


def test_a_copy_marked_without_moving_functions():
    returns = "\n\n".join(f"def f{i}(a):\n    a.step{i}('word{i}')\n    return" for i in range(40))
    marked = embed(returns, KEY, reorder=False)["marked"]
    as_moved = detect(marked, KEY, original=Original([("a.py", returns)]))
    kept = detect(marked, KEY, original=Original([("a.py", returns)], reorder=False))
    assert kept["k"] == kept["n"] == 40
    assert as_moved["k"] < 35


def test_a_script_without_functions_can_be_compared():
    script = "\n".join(f"if a > {i}:\n    x = [{i}]\nelse:\n    x = {{}}" for i in range(20))
    marked = embed(script, KEY)["marked"]
    original = Original([("other.py", "def f(): return"), ("a.py", script)])
    r = detect_many([("a.py", marked)], KEY, original=original)
    assert r["k"] == r["n"] == 40


def test_nothing_in_common_means_no_evidence():
    r = detect("x = []\n", KEY, original=Original([("a.py", "def f(): return")]))
    assert (r["n"], r["p"], r["verdict"]) == (0, 1.0, "too little code to decide")
    assert Original([("a.py", "x = 1")]).empty
    assert not Original([("a.py", "x = []")]).empty


def test_cli_compares_a_copy_marked_without_moving_functions(tmp_path, capsys):
    source = "\n\n".join(f"def f{i}(a):\n    a.step{i}()\n    return" for i in range(40)) + "\n"
    mine, copy = tmp_path / "mine.py", tmp_path / "copy.py"
    mine.write_text(source, encoding="utf-8")
    common = ["--key", KEY, "--keep-order"]
    assert main(["embed", str(mine), "--out", str(copy), *common]) == 0
    assert main(["detect", str(copy), "--original", str(mine), *common]) == 0
    assert "sites      40/40 match" in capsys.readouterr().out
