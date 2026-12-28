"""The stored rewrites by language models still give the results the README reports."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("ai_rewrite", ROOT / "eval" / "ai_rewrite.py")
ai_rewrite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ai_rewrite)

RESULTS = list(ai_rewrite.results())


# Detected by name only, with the original, and after the functions were sorted too.
# This is the table in the README, misses included.
TABLE = {
    ("qwen3-coder-30b", "refactor"): (2, 2, 2, 2),
    ("qwen3-coder-30b", "disguise"): (6, 3, 6, 6),
    ("gemma-4-26b", "refactor"): (3, 0, 3, 0),
    ("gemma-4-26b", "disguise"): (3, 0, 1, 0),
}


def test_the_readme_reports_what_the_detector_finds():
    found = {}
    for r in RESULTS:
        assert "error" not in r
        row = found.setdefault((r["model"], r["style"]), [0, 0, 0, 0])
        row[0] += 1
        for i, way in enumerate(ai_rewrite.WAYS, 1):
            row[i] += r[way]["detected"]
    assert {k: tuple(v) for k, v in found.items()} == TABLE

    names = {"qwen3-coder-30b": "Qwen3-Coder 30B", "gemma-4-26b": "Gemma 4 26B"}
    readme = (ROOT / "README.md").read_text(encoding="utf-8").replace("*", "")
    for (model, style), (total, *hits) in TABLE.items():
        (line,) = [ln for ln in readme.splitlines() if f"| {names[model]} | {style} |" in ln]
        assert [c.strip() for c in line.split("|")[4:7]] == [f"{h} of {total}" for h in hits]


def test_other_keys_stay_at_chance():
    ps = []
    for r in RESULTS:
        code = (ai_rewrite.OUT / r["file"]).read_text(encoding="utf-8")
        source = ai_rewrite.PROGRAMS[r["program"]].read_text(encoding="utf-8")
        original = ai_rewrite.Original([("original.py", source)])
        for i in range(40):
            ps.append(ai_rewrite.detect(code, f"unrelated-{i}", False, original)["p"])
    assert sum(p < 0.05 for p in ps) / len(ps) < 0.08
