"""Marking typed code must not add type errors.

mypy gives a name the type of its first assignment in the text. Swapping two
branches or moving a method can change which assignment that is, so some places
and some methods stay as they are. Which ones may depend only on the program:
if it depended on the spelling or the key, the test statistics would be wrong.
"""

import ast
import textwrap

import pytest

from nightshade import embed
from nightshade.core import collect_sites
from nightshade.order import sequences
from nightshade.text import Text, read

SKIPPED = "a name gets its type in one of the branches"


def branch_sites(code: str) -> list[bool]:
    """For every swappable if/else, in order: may it be rewritten?"""
    tree = ast.parse(textwrap.dedent(code))
    return [not s.inert for s in collect_sites(tree) if s.kind == "S1"]


def facts(code: str):
    src, tree = read(code)
    sites = sorted((s.sid, s.inert) for s in collect_sites(tree))
    return sites, sorted(sorted(q) for q in sequences(tree, Text(src, tree)))


STAYS = {
    "both branches give the type": """
        def f(a: int):
            if a > 1:
                x = g(a)
            else:
                x = None
            return x
        """,
    "one branch gives the type, the other uses the name": """
        def f(a: int):
            for i in g(a):
                if i == a:
                    x = g(i)
                else:
                    print(x)
        """,
    "constants of different types": """
        def f(a: int):
            if a > 1:
                x = 1
            else:
                x = "one"
        """,
    "the annotation stands in one branch": """
        def f(a: int):
            if a > 1:
                x: int = 1
            else:
                x = 2
        """,
    "None does not give a type": """
        def f(a: int):
            x = None
            if a > 1:
                x = g(a)
            else:
                x = h(a)
        """,
    "the first item gives the type of a list": """
        def f(a: int):
            x = []
            if a > 1:
                x.append(g(a))
            else:
                x.append(None)
        """,
    "both branches import the name": """
        import typing
        if VERSION > 1:
            from new import thing
        else:
            from old import thing
        """,
    "a type alias in a file without annotations": """
        from typing import TypeVar
        if FAST:
            Alias = Some[T, T]
        else:
            Alias = Some[T, None]
        """,
    "an attribute that no other place gives a type": """
        class C:
            def f(self, a: int):
                if a > 1:
                    self.x = g(a)
                else:
                    self.x = None
        """,
}

MAY_CHANGE = {
    "both branches give the same type": """
        def f(a: int):
            if a > 1:
                x = 1
            else:
                x = 2
        """,
    "the type is known before": """
        def f(a: int):
            x = g(a)
            if a > 1:
                x = 1
            else:
                x = "one"
        """,
    "the list has its annotation": """
        def f(a: int):
            x: list[int] = []
            if a > 1:
                x.append(g(a))
            else:
                x.append(1)
        """,
    "each branch has its own names": """
        def f(a: int):
            if a > 1:
                x = g(a)
            else:
                y = h(a)
        """,
    "__init__ gives the attribute its type": """
        class C:
            def f(self, a: int):
                if a > 1:
                    self.x = g(a)
                else:
                    self.x = None

            def __init__(self):
                self.x = h()
        """,
    "the class body declares the attribute": """
        class C:
            x: int

            def f(self, a: int):
                if a > 1:
                    self.x = g(a)
                else:
                    self.x = 0
        """,
}


@pytest.mark.parametrize("code", STAYS.values(), ids=STAYS)
def test_a_branch_that_gives_a_name_its_type_stays(code):
    assert branch_sites(code) == [False]
    code = textwrap.dedent(code)
    branches = code[code.index("if ") :]
    for key in range(8):
        assert embed(code, f"k{key}")["marked"].endswith(branches)


@pytest.mark.parametrize("code", MAY_CHANGE.values(), ids=MAY_CHANGE)
def test_other_branches_of_typed_code_carry_a_mark(code):
    assert branch_sites(code) == [True]


def test_code_without_types_is_not_restricted():
    for code in STAYS.values():
        plain = textwrap.dedent(code).replace(": int", "").replace("typing", "types")
        assert branch_sites(plain) == [True]


def test_neither_branch_counts_as_the_first():
    # Inside the second branch `x` must still be new, whichever branch comes first.
    code = """
        def f(a: int):
            if a > 1:
                x = 1
            else:
                x = 2
                if a > 0:
                    x = 3
                else:
                    x = "three"
        """
    outer, inner = branch_sites(code)
    assert not outer  # int or str, depending on the order
    swapped = """
        def f(a: int):
            if not a > 1:
                x = 2
                if a > 0:
                    x = 3
                else:
                    x = "three"
            else:
                x = 1
        """
    assert facts(textwrap.dedent(code)) == facts(textwrap.dedent(swapped))
    assert inner == branch_sites(swapped)[1]


CLASS = """
class Job:
    name = ""

    def __init__(self):
        self.size = 0

    def start(self, clock: int):
        self.started = read(clock)

    def seconds(self):
        return self.started

    def grow(self):
        self.size += 1

    def rename(self):
        self.name = "x"

    def label(self):
        return self.name

    def total(self):
        return self.size
"""


def test_methods_that_share_a_new_attribute_keep_their_place():
    src, tree = read(CLASS)
    (free,) = sequences(tree, Text(src, tree))
    names = {str(name).rsplit("|", 1)[-1] for name in free}
    assert names == {"grow", "rename", "label", "total"}
    for key in range(8):
        marked = embed(CLASS, f"k{key}")["marked"]
        order = [n.name for n in ast.parse(marked).body[0].body if isinstance(n, ast.FunctionDef)]
        assert order[:3] == ["__init__", "start", "seconds"]


def test_marking_does_not_change_what_may_be_marked():
    code = "\n".join(textwrap.dedent(c) for c in [*STAYS.values(), *MAY_CHANGE.values(), CLASS])
    before = facts(code)
    assert any(inert == SKIPPED for _, inert in before[0])
    for key in range(25):
        assert facts(embed(code, f"k{key}")["marked"]) == before
