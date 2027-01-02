"""The simulated attacks must be fair: they change the text, not the program."""

import contextlib
import io

import pytest

from nightshade import detect, embed
from nightshade.attacks import ATTACKS, rename, strip


def output(src):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        exec(compile(src, "<demo>", "exec"), {"__name__": "__main__"})
    return out.getvalue()


@pytest.fixture(scope="module")
def demo():
    with open("samples/demo.py", encoding="utf-8") as fh:
        return fh.read()


@pytest.mark.parametrize("name", ATTACKS)
def test_demo_still_runs_and_the_fingerprint_survives(demo, name):
    marked = embed(demo, "uet-2026-demo-key")["marked"]
    attacked = ATTACKS[name](marked)
    assert attacked != marked
    assert output(attacked) == output(marked) == output(demo)
    assert detect(attacked, "uet-2026-demo-key")["detected"]


def test_strip_removes_docstrings_and_comments():
    assert strip('"""m"""\ndef f():\n    """d"""  # c\n') == "\ndef f():\n    pass"[1:]


def test_rename_leaves_public_names_alone():
    src = (
        "import os\n"
        "class Box:\n"
        "    size = 1\n"
        "    def grow(self, amount):\n"
        "        self.size += amount\n"
        "        return os.path.join(str(amount), 'x')\n"
        "def make(count, *, v1=0):\n"
        "    return [Box() for _ in range(count + v1)]\n"
        "boxes = make(count=2, v1=1)\n"
        "print(len(boxes), boxes[0].grow(amount=3), boxes[0].size)\n"
    )
    renamed = rename(src)
    assert "count" not in renamed
    assert "def grow(self" in renamed
    assert output(renamed) == output(src)
