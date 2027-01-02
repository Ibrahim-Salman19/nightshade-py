"""The stored rewrites by language models still give the results the README reports."""

import importlib.util
from pathlib import Path

from nightshade.detection import _score_files, read_files

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("ai_rewrite", ROOT / "eval" / "ai_rewrite.py")
ai_rewrite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ai_rewrite)

RESULTS = list(ai_rewrite.results())


NAMES = {"qwen3-coder-30b": "Qwen3-Coder 30B", "gemma-4-26b": "Gemma 4 26B"}

# Answers of one file each. Detected by name only, with the original, and after the
# functions were sorted too. This is the table in the README, misses included.
TABLE = {
    ("qwen3-coder-30b", "refactor"): (2, 2, 2, 2),
    ("qwen3-coder-30b", "disguise"): (11, 4, 11, 9),
    ("gemma-4-26b", "refactor"): (8, 0, 7, 0),
    ("gemma-4-26b", "disguise"): (18, 0, 7, 0),
}
# The p-values for the project of five files, all of them together.
PROJECTS = {
    ("qwen3-coder-30b", "disguise", 0): ("2.4e-6", "3.1e-37", "9.3e-10"),
    ("gemma-4-26b", "refactor", 0): ("0.02", "1.7e-20", "0.51"),
    ("gemma-4-26b", "disguise", 0): ("0.40", "1.7e-4", "1.00"),
    ("gemma-4-26b", "disguise", 1): ("1.00", "3.8e-17", "1.00"),
    ("gemma-4-26b", "disguise", 2): ("0.15", "5.8e-17", "0.37"),
}


def readme_row(*cells):
    """The cells after these in the one row of the README that starts with them."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8").replace("*", "")
    start = f"| {' | '.join(cells)} |"
    (line,) = [ln for ln in readme.splitlines() if ln.strip().startswith(start)]
    return [c.strip() for c in line.strip()[len(start) :].split("|")[:-1]]


def test_the_readme_reports_what_the_detector_finds():
    found = {}
    for r in RESULTS:
        assert "error" not in r
        if r["files"] > 1:
            continue
        row = found.setdefault((r["model"], r["style"]), [0, 0, 0, 0])
        row[0] += 1
        for i, way in enumerate(ai_rewrite.WAYS, 1):
            row[i] += r[way]["detected"]
    assert {k: tuple(v) for k, v in found.items()} == TABLE

    for (model, style), (total, *hits) in TABLE.items():
        assert readme_row(NAMES[model], style)[1:] == [f"{h} of {total}" for h in hits]


def test_the_readme_reports_what_is_found_in_a_whole_project():
    def short(p):
        return f"{p:.2f}" if p >= 0.01 else f"{p:.1e}".replace("e-0", "e-")

    found = {}
    for r in RESULTS:
        if r["files"] > 1:
            assert r["files"] == 5
            found[r["model"], r["style"], r["run"]] = tuple(
                short(r[way]["p"]) for way in ai_rewrite.WAYS
            )
    assert found == PROJECTS
    for (model, style, run), ps in PROJECTS.items():
        assert readme_row(NAMES[model], f"{style}, key {run + 1}") == list(ps)


def test_the_summary_at_the_top_of_the_readme_counts_the_same_answers():
    def hits(**wanted):
        found = [
            r["compared"]["detected"]
            for r in RESULTS
            if all((r["files"] > 1 if k == "whole" else r[k]) == v for k, v in wanted.items())
        ]
        return f"{sum(found)} of {len(found)}"

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    refactored = hits(style="refactor", whole=False)
    assert f"{refactored} files that a model refactored" in readme
    assert f"{hits(style='disguise', whole=False)} that it was told to disguise" in readme
    assert f"project of five files was found {hits(whole=True)} times" in readme


def test_other_keys_stay_at_chance():
    ps = []
    for r in RESULTS:
        if r["files"] > 1:
            continue
        code = r["path"].read_text(encoding="utf-8")
        evidence = read_files([(r["program"], code)], ai_rewrite.original_of(r["program"]))
        ps += [_score_files(b"unrelated-%d" % i, evidence)[0]["p"] for i in range(200)]
    assert sum(p < 0.05 for p in ps) / len(ps) < 0.05
    assert sum(p < 0.001 for p in ps) / len(ps) < 0.001
