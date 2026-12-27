"""What embedding may and may not do to a file."""

import ast
import io
import sys
import tokenize
from collections import Counter

import pytest

from nightshade import InvalidKey, SourceError, commitment, detect, embed
from nightshade.keys import MAX_KEY_BYTES

KEYS = [f"key-{i}" for i in range(24)]  # enough that every site takes both bits


def marks(src):
    """The marked text under many keys, each checked for validity."""
    out = set()
    for key in KEYS:
        r = embed(src, key)
        assert r["equivalent"]
        compile(r["marked"].removeprefix("\ufeff"), "<marked>", "exec", dont_inherit=True)
        out.add(r["marked"])
    return out


def comments(src):
    tokens = tokenize.generate_tokens(io.StringIO(src).readline)
    return Counter(t.string for t in tokens if t.type == tokenize.COMMENT)


@pytest.mark.parametrize(
    ("kind", "spellings"),
    [
        ("S8", {"x = []\n", "x = list()\n"}),
        ("S8", {"x = {}\n", "x = dict()\n"}),
        ("S7", {"def f():\n    return\n", "def f():\n    return None\n"}),
        ("S6", {"while f():\n    pass\n", "while f():\n    ...\n"}),
        ("S4", {"for x in [1, 2]:\n    f(x)\n", "for x in (1, 2):\n    f(x)\n"}),
        ("S4", {"y = x in [1]\n", "y = x in (1,)\n"}),
        ("S2", {"y = a if c else b\n", "y = b if not c else a\n"}),
        ("S2", {"y = a if k in d else b\n", "y = b if k not in d else a\n"}),
        ("S2", {"y = a if v is None else b\n", "y = b if v is not None else a\n"}),
        ("S1", {"if c:\n    f()\nelse:\n    g()\n", "if not c:\n    g()\nelse:\n    f()\n"}),
        (
            "S3",
            {
                "def f(c):\n    if c:\n        return 1\n    return 2\n",
                "def f(c):\n    if c:\n        return 1\n    else:\n        return 2\n",
            },
        ),
    ],
)
def test_each_kind_has_exactly_its_two_spellings(kind, spellings):
    for src in spellings:
        assert marks(src) == spellings
        assert [s["kind"] for s in detect(src, "k")["sites"]] == [kind]


# --------------------------------------------------------------------------- #
# places that must be left alone
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "src",
    [
        # `return None` is a compile error in an async generator, though it parses
        "async def f(x):\n    yield 1\n    return\n",
        # type checkers reject anything but a literal here
        "from typing import Callable\n\ndef f(cb: Callable[[], int]) -> Callable[[], str]: 1\n",
        "from typing import Callable\n\nHandler = Callable[[], None]\n",
        "import collections\n\nEmpty = collections.namedtuple('Empty', [])\n",
        "__all__ = []\n",
        # a stub body that is not `...` fails type checking when a value is promised
        "class P:\n    def size(self) -> int: ...\n",
        # and so does a bare `return` where a value is promised
        "def find(x) -> int | None:\n    f(x)\n    return None\n",
        # `list` is not the builtin
        "list = tuple\nx = []\n",
        "from helpers import *\nx = []\n",
        "def f(list):\n    return []\n",
    ],
)
def test_left_alone(src):
    assert marks(src) == {src}


def test_function_annotated_to_return_none_is_still_marked():
    src = "def f(x) -> None:\n    g(x)\n    return\n"
    assert marks(src) == {src, src.replace("return\n", "return None\n")}


def test_async_function_that_is_not_a_generator_is_still_marked():
    src = "async def f(x):\n    def g():\n        yield 1\n    return\n"
    assert marks(src) == {src, src.replace("return\n", "return None\n")}


@pytest.mark.skipif(sys.version_info < (3, 12), reason="PEP 695 syntax")
def test_type_parameter_can_shadow_a_builtin():
    src = "def f[list](x):\n    y = []\n    return y\n"
    assert marks(src) == {src}


def test_swap_that_only_the_compiler_rejects_is_undone():
    # Swapping the branches would put `x = 2` before `global x`.
    src = (
        "def f(c):\n    if c:\n        global x\n        x = 1\n    else:\n        x = 2\n"
        "    y = []\n    return y\n"
    )
    assert all("    if c:\n        global x\n" in m for m in marks(src))
    assert any("list()" in m for m in marks(src))  # the rest of the file is still marked


# --------------------------------------------------------------------------- #
# text details
# --------------------------------------------------------------------------- #
def test_keywords_never_fuse_with_the_replacement():
    assert marks("def f():\n    return[]\n") == {
        "def f():\n    return[]\n",
        "def f():\n    return list()\n",
    }
    assert marks('y = "a"if c else"b"\n') == {'y = "a"if c else"b"\n', 'y = "b"if not c else"a"\n'}
    assert marks('y = "a"if c else b\n') == {'y = "a"if c else b\n', 'y = b if not c else "a"\n'}


COMMENTED = """\
def f(a, b, xs):  # c0
    if a:  # when a
        # about a
        g(a)
    else:  # when not a
        g(b)
        # after b
    y = (
        a  # first
        if b  # condition
        else xs  # second
    )
    for x in [
        1  # only one
    ]:
        g(x)
    if y:
        return a
    # explains the rest
    z = {}  # empty
    return z


def h(a):
    if a:
        return 1
    else:  # fallback
        return 2
"""


def test_every_comment_survives_every_key():
    results = marks(COMMENTED)
    assert len(results) > 10
    for m in results:
        assert comments(m) == comments(COMMENTED)


def test_swapped_branches_keep_their_own_comments():
    swapped = [m for m in marks(COMMENTED) if "if not a:" in m]
    assert swapped
    for m in swapped:
        assert (
            "if not a:  # when not a\n        g(b)\n        # after b\n    else:  # when a\n" in m
        )


def test_line_directives_are_not_moved():
    src = "if c:  # noqa: E501\n    f()\nelse:\n    g()\n"
    assert marks(src) == {src}


def test_multi_line_strings_are_not_reindented():
    src = 'def f(c):\n    if c:\n        return 1\n    return """\n  text\n"""\n'
    assert marks(src) == {src}


@pytest.mark.parametrize("newline", ["\n", "\r\n"])
@pytest.mark.parametrize("bom", ["", "\ufeff"])
@pytest.mark.parametrize("last", ["", "end"])
def test_line_endings_bom_and_final_newline_are_kept(newline, bom, last):
    lines = ["def f():", "    x = []", "    return", ""]
    src = bom + newline.join(lines if last else lines[:-1])
    results = marks(src)
    assert len(results) == 4
    for m in results:
        assert m.startswith("\ufeff") == bool(bom)
        assert m.count("\r\n") == src.count("\r\n")
        assert m.count("\n") == src.count("\n")
        assert m.endswith("\n") == src.endswith("\n")


def test_tabs_and_non_ascii_text():
    src = (
        'def f(é):\n\tif é:\n\t\treturn "ü"\n\tλ = "→" if é in ["ß", "日本"] else {}\n\treturn λ\n'
    )
    for m in marks(src):
        assert "    " not in m
        assert m.isascii() is False


def test_unchanged_file_is_returned_untouched():
    src = "x = 1\r\ny = 2"  # mixed: no final newline, CRLF, no sites
    assert embed(src, "k")["marked"] == src


def test_f_string_literal_text_never_changes():
    ns_a, ns_b = {}, {}
    src = 'def f(a, x):\n    return f"{[]} {x if a else 0:>4} {{}} {x!r}"\n'
    exec(src, ns_a)
    for m in marks(src):
        exec(m, ns_b)
        assert ns_a["f"](1, 7) == ns_b["f"](1, 7)


# --------------------------------------------------------------------------- #
# errors
# --------------------------------------------------------------------------- #
def test_bad_input_raises_documented_errors():
    with pytest.raises(SyntaxError):
        embed("def f(:\n", "k")
    with pytest.raises(SourceError):
        detect("x = " + "+".join(["a"] * 50_000), "k")
    with pytest.raises(InvalidKey):
        embed("x = 1\n", "")
    with pytest.raises(InvalidKey):
        detect("x = 1\n", "")


def test_huge_integer_literal():
    # repr() of an int this long raises ValueError
    assert detect(f"if x == 0x{'f' * 5000}:\n    a()\nelse:\n    b()\n", "k")["n"] == 1


def test_key_whose_commitment_is_the_hmac_key_is_refused():
    longest = "k" * MAX_KEY_BYTES
    assert embed("x = []\n", longest)["commitment"] == commitment(longest)
    with pytest.raises(InvalidKey):
        embed("x = []\n", longest + "k")
    detect("x = []\n", longest + "k")  # old marks can still be checked


def test_time_budget_returns_a_valid_partial_result():
    src = "".join(f"def f{i}(a):\n    x = []\n    return\n\n" for i in range(300))
    r = embed(src, "k", time_budget=1e-9)
    assert r["equivalent"]
    assert r["marked"] == src
    assert r["n_flipped"] == 0


def test_embedding_twice_changes_nothing_more():
    with open("samples/demo.py", encoding="utf-8") as fh:
        once = embed(fh.read(), "k")["marked"]
    assert embed(once, "k")["marked"] == once
    assert ast.dump(ast.parse(once))
