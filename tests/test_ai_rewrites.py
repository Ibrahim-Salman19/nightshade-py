"""The stored rewrites by language models still give the results the README reports."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("ai_rewrite", ROOT / "eval" / "ai_rewrite.py")
ai_rewrite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ai_rewrite)

RESULTS = list(ai_rewrite.results())


def test_there_are_answers_in_both_styles():
    assert {r["style"] for r in RESULTS} == {"refactor", "disguise"}


@pytest.mark.parametrize("r", RESULTS, ids=lambda r: f"{r['model']}-{r['program']}-{r['style']}")
def test_a_rewrite_is_recognised_with_the_original(r):
    assert "error" not in r
    assert r["compared"]["detected"], r["compared"]["p"]


def test_other_keys_stay_at_chance():
    ps = []
    for r in RESULTS:
        code = (ai_rewrite.OUT / r["file"]).read_text(encoding="utf-8")
        source = ai_rewrite.PROGRAMS[r["program"]].read_text(encoding="utf-8")
        original = ai_rewrite.Original([("original.py", source)])
        for i in range(40):
            ps.append(ai_rewrite.detect(code, f"unrelated-{i}", False, original)["p"])
    assert sum(p < 0.05 for p in ps) / len(ps) < 0.08
