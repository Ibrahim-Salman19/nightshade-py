"""Site ids are a storage format. These tests fail if a change would orphan old marks.

The expected values were produced by the first public build on Python 3.12. They
must hold on every supported Python version. If one of them fails, fix the code,
not the test: code marked in the past cannot be marked again.
"""

import ast
import hashlib
import sys

import pytest

from nightshade import detect
from nightshade.core import collect_sites

EXPRESSIONS = """\
def f(a, b, *args, k=1, **kw):
    if g(a, *b, k=2, **kw) and not a.attr[1:2, ::3]:
        x = 1
    else:
        x = 2
    if a in ("s", b"b", 1.5, 2j, None, True, ...):
        x = 3
    else:
        x = 4
    if a == f"{a!r:>{b}} text {k:.2f}" "tail" or -a + ~b ** 2 // 3:
        x = 5
    else:
        x = 6
    y = 1 if (lambda q, /, r=1, *s, t, u=2, **v: q)(a) else 2
    z = b if [i for i in a if i for j in i] == {i: j for i, j in b} else a
    w = {1, *a} if a < b <= 3 != 4 is not None else {**kw, "k": 1}
    if (n := a) == {i async for i in b} or (yield) or (i for i in a):
        return
    for q in [a, "x", (1, 2)]:
        pass
    return None
"""


def ids(src):
    return [s.sid for s in collect_sites(ast.parse(src))]


def digest(src):
    return hashlib.sha256("\n".join(ids(src)).encode()).hexdigest()


def test_ids_of_every_expression_type():
    assert digest(EXPRESSIONS) == "80f398fa4e7bb295625d079c25d86341847a07f2468a745b2c89d48bd0649df5"


def test_ids_of_the_sample():
    with open("samples/demo.py", encoding="utf-8") as fh:
        assert (
            digest(fh.read()) == "a3030ab9ea122d9ead22a806110df11be19cddeb1cf99feb5ae29c8bfdf313bd"
        )


def test_a_mark_made_by_the_first_build_is_still_found():
    with open("tests/data/demo_marked_v0.py", encoding="utf-8") as fh:
        d = detect(fh.read(), "uet-2026-demo-key")
    assert (d["k"], d["n"]) == (30, 31)
    assert d["detected"]


def test_string_prefix_and_number_spelling_do_not_matter():
    # formatters rewrite these
    assert ids("if x == u'a': f()\nelse: g()\n") == ids("if x == 'a': f()\nelse: g()\n")
    assert ids("if x == 0XFF: f()\nelse: g()\n") == ids("if x == 255: f()\nelse: g()\n")


@pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 695 syntax")
def test_new_syntax_is_walked():
    assert len(ids("class A[T: (int, str)]:\n    x: list[T] = []\ntype B[T] = T\n")) == 1
