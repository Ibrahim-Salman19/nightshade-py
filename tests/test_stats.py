"""The p-values must mean what they say."""

import math
import random

import pytest

from nightshade import detect_many, embed
from nightshade.stats import binom_pvalue, combine, critical_k, majority_votes, verdict


def reference(k, n):
    return sum(math.comb(n, j) for j in range(k, n + 1)) / 2**n


def test_binomial_tail_is_exact():
    for n in range(1, 60):
        for k in range(n + 1):
            assert binom_pvalue(k, n) == reference(k, n)
    assert binom_pvalue(0, 0) == 1.0
    assert binom_pvalue(5, 4) == 0.0
    assert binom_pvalue(3000, 3000) == 0.0  # below the smallest float, not an error


def test_critical_k_is_the_threshold():
    for n in range(200):
        k = critical_k(n, 20)
        assert k == n + 1 or binom_pvalue(k, n) < 0.05
        assert k == 0 or binom_pvalue(k - 1, n) >= 0.05


def test_verdict_needs_enough_sites():
    assert verdict(0.0, 7) == "too few sites to decide"
    assert "very strong" in verdict(1e-9, 30)


def test_majority_votes_count_each_id_once():
    files = [[("a", 1), ("b", 0), ("c", 1)], [("a", 1), ("b", 1)], [("a", 0)]]
    assert majority_votes(files) == [("a", 1), ("c", 1)]  # b is a tie


def test_combine_pays_for_every_file_tried():
    assert combine(0.5, [0.01, 0.5]) == pytest.approx(0.04)
    assert combine(1e-9, [0.5, 0.5]) == pytest.approx(2e-9)
    assert combine(0.02, [0.02]) == 0.02  # one file: one test, nothing to correct


def plain_module(rnd):
    """Unmarked code in a consistent style, the way real projects are written."""
    out = []
    for i in range(12):
        name = rnd.choice(["load", "save", "scan", "merge"])
        out.append(
            f"def {name}{i}(items, flag):\n"
            f"    found = []\n"
            f"    if flag is None:\n        return\n"
            f"    for x in items:\n        if x > {rnd.randint(0, 9)}:\n"
            f"            found.append(x)\n"
            f"        else:\n            pass\n"
            f"    return found if flag else {{}}\n"
        )
    return "\n\n".join(out)


def test_unmarked_repository_is_not_flagged():
    """Regression: counting every occurrence of a repeated id as independent
    evidence gave p < 0.001 for about 10% of keys on unmarked code."""
    rnd = random.Random(5)
    files = [(f"m{i}.py", plain_module(rnd)) for i in range(25)]
    results = [detect_many(files, f"unrelated-key-{i}", with_control=False) for i in range(60)]
    assert sum(r["p"] < 0.05 for r in results) <= 6
    assert not any(r["detected"] for r in results)


def test_one_marked_file_in_a_large_unmarked_tree_is_found():
    with open("samples/demo.py", encoding="utf-8") as fh:
        marked = embed(fh.read(), "the-key")["marked"]
    rnd = random.Random(6)
    files = [(f"m{i}.py", plain_module(rnd)) for i in range(40)]
    files.insert(17, ("copied.py", marked))
    r = detect_many(files, "the-key")
    assert r["detected"]
    assert min(r["files"], key=lambda f: f["p"])["file"] == "copied.py"
    assert not detect_many(files, "another-key")["detected"]


def test_marked_repository_is_found_and_bad_files_are_reported():
    rnd = random.Random(7)
    files = [(f"m{i}.py", embed(plain_module(rnd), "the-key")["marked"]) for i in range(10)]
    r = detect_many([*files, ("broken.py", "def f(:\n")], "the-key")
    assert r["detected"]
    assert r["k"] == r["n"]
    assert [s["file"] for s in r["skipped"]] == ["broken.py"]
    assert 0.3 < r["control"]["k"] / r["control"]["n"] < 0.7


def test_empty_input():
    r = detect_many([], "k")
    assert (r["n"], r["p"], r["detected"]) == (0, 1.0, False)
