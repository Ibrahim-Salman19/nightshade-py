"""Correctness tests that need only Python: `python3 tests/test_watermark.py`, or pytest.

The main test is differential: we fingerprint real stdlib modules, import the
marked copy next to the original, and compare their outputs on thousands of
random inputs.
"""

import ast
import os
import random
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from nightshade.watermark import detect, embed, equivalent  # noqa: E402

KEY = "test-key-123"
STDLIB = os.path.dirname(os.__file__)


def _load(name, src):
    mod = types.ModuleType(name)
    mod.__file__ = f"<{name}>"
    exec(compile(src, mod.__file__, "exec"), mod.__dict__)  # trusted: stdlib source we just marked
    return mod


def _marked(modname):
    with open(os.path.join(STDLIB, modname + ".py"), encoding="utf-8") as fh:
        src = fh.read()
    r = embed(src, KEY)
    assert r["equivalent"], modname
    return src, r


def test_roundtrip_detects_and_wrong_key_does_not():
    _, r = _marked("textwrap")
    assert r["n_sites"] >= 8
    d = detect(r["marked"], KEY)
    assert d["p"] < 1e-3
    assert detect(r["marked"], "another-key")["p"] > 1e-3


def test_survives_reformat_and_comment_strip():
    _, r = _marked("shlex")
    attacked = ast.unparse(ast.parse(r["marked"]))  # drops comments + all formatting
    assert detect(attacked, KEY)["p"] < 1e-3


def test_comments_and_formatting_are_preserved():
    src = "def f(x):\n    # keep me\n    out = []  # and me\n    return out\n"
    r = embed(src, "k")
    assert "# keep me" in r["marked"]
    assert "# and me" in r["marked"]


def test_shadowed_builtin_is_not_touched():
    src = "list = 3\ndef f():\n    a = []\n    return a\n"
    sites = detect(src, "k")["sites"]
    assert not any(s["kind"] == "S8" for s in sites)


def test_differential_textwrap():
    src, r = _marked("textwrap")
    a, b = _load("tw_a", src), _load("tw_b", r["marked"])
    rnd = random.Random(1)
    words = ["alpha", "be", "c", "delta-epsilon", "x" * 30, "\tTab", "end.", "  ", "\n"]
    for _ in range(2000):
        text = " ".join(rnd.choice(words) for _ in range(rnd.randint(0, 40)))
        w = rnd.randint(5, 60)
        assert a.wrap(text, w) == b.wrap(text, w)
        blw = rnd.random() < 0.5
        assert a.fill(text, w, break_long_words=blw) == b.fill(text, w, break_long_words=blw)
        assert a.dedent(text) == b.dedent(text)
        assert a.shorten(text, max(w, 12)) == b.shorten(text, max(w, 12))


def test_differential_shlex_and_bisect():
    src, r = _marked("shlex")
    a, b = _load("sh_a", src), _load("sh_b", r["marked"])
    rnd = random.Random(2)
    alphabet = "ab c'\"\\#;|&\t\n$"
    for _ in range(3000):
        s = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 25)))
        for posix in (True, False):
            try:
                ra = a.split(s, comments=True, posix=posix)
            except ValueError as e:
                ra = ("err", str(e))
            try:
                rb = b.split(s, comments=True, posix=posix)
            except ValueError as e:
                rb = ("err", str(e))
            assert ra == rb, s
        assert a.quote(s) == b.quote(s)


def test_equivalence_checker_rejects_real_changes():
    assert equivalent("x = []\n", "x = list()\n")
    assert not equivalent("x = []\n", "x = [1]\n")
    assert not equivalent("if a:\n    f()\nelse:\n    g()\n", "if a:\n    g()\nelse:\n    f()\n")


def test_wrong_key_control_is_calibrated():
    """Many wrong keys should look like chance: median near 50%, about 5% at p < 0.05."""
    with open(os.path.join(ROOT, "samples", "demo.py"), encoding="utf-8") as fh:
        marked = embed(fh.read(), "k1")["marked"]
    d = detect(marked, "k1")
    c = d["control"]
    assert c["keys"] >= 100
    assert c["n"] == d["n"]
    assert 0.35 <= c["k"] / c["n"] <= 0.65
    assert c["frac_p05"] < 0.12
    assert c["p_empirical"] < 0.01  # the real key beats essentially every wrong key


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
