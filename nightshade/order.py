"""The second channel: neighbouring functions stand in an order chosen by the key.

A rewrite by a language model tends to respell code in the common way, which
wipes out the spelling bits of ``core``. The order of the functions is a second
place for the mark that does not depend on spelling: the key sorts the functions
that stand next to each other in a module or a class. Seven of them can stand in
5,040 orders. ``matching`` finds the functions again if they were renamed, and
``eval/ai_rewrite.py`` measures what rewrites by language models leave.

Moving a function is safe only if nothing can tell the difference while the
module or class body runs. A *region* is a run of ``def`` statements where that
holds: nothing between them, and no decorator, default or annotation that could
run code that looks at the other functions. Within a region the names end up
bound to the same functions in any order.

What does change is what always changes when code is moved: line numbers, and
the order in which ``vars(module)`` or ``vars(cls)`` lists its functions. Known
tools that read that order (pytest, PLY) are avoided by name.

The names used for ranking (``order|<class path>|<function>``) are a storage
format, like the site ids in ``core``.
"""

from __future__ import annotations

import ast
import hmac
import re
from bisect import bisect_left
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from .core import (
    Bindings,
    Names,
    _Canon,
    _is_not,
    _s8_kind,
    attributes_of,
    first_param,
)
from .stats import MAX_SEQUENCE, Count
from .text import Text

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef
_Move = tuple[int, int, int, int]  # start and end of the place, and of the text put there

# Decorators and class decorators from the standard library that neither look at
# nor call anything else in the module.
_PURE_DECORATORS = frozenset(
    {
        "abc.abstractmethod",
        "contextlib.asynccontextmanager",
        "contextlib.contextmanager",
        "functools.cache",
        "functools.cached_property",
        "functools.lru_cache",
        "typing.final",
        "typing.no_type_check",
        "typing.override",
        "typing_extensions.override",
    }
)
_PURE_BUILTIN_DECORATORS = frozenset({"classmethod", "property", "staticmethod"})
_PURE_CLASS_DECORATORS = frozenset(
    {
        "dataclasses.dataclass",
        "functools.total_ordering",
        "typing.final",
        "typing.runtime_checkable",
    }
)
_ACCESSORS = frozenset({"setter", "getter", "deleter"})

# Tests run, and PLY tries its rules, in the order they are written. `main` stays
# where readers expect it.
_FIXED_NAME = re.compile(r"test|[pt]_|main$|__.*__$", re.I)

# Comments that belong to a place in the file rather than to the next function.
_PLACE_COMMENT = re.compile(
    r"#\s*(?:(?:fmt|yapf|isort|pylint|ruff|mypy|pyright|type|pragma)\s*:|(?:end)?region\b|\W{3,})",
    re.I,
)


def fixed_name(name: str) -> bool:
    """True for names that are never moved, because something may rely on their place."""
    return _FIXED_NAME.match(name) is not None


@dataclass(frozen=True)
class Member:
    """A function in a region."""

    node: FunctionNode
    index: int  # position in the body that holds it
    free: bool  # may trade places with the other free members


@dataclass(frozen=True)
class Region:
    container: str  # dotted path of the class, or "" for the module
    members: tuple[Member, ...]
    body: Sequence[ast.stmt] = field(repr=False, compare=False)

    @property
    def free(self) -> list[Member]:
        return [m for m in self.members if m.free]


# --------------------------------------------------------------------------- #
# what may be moved
# --------------------------------------------------------------------------- #
class _Purity:
    """Decides whether the code that runs with a ``def`` can notice its neighbours."""

    def __init__(self, tree: ast.AST, info: Bindings):
        self.info = info
        self.imports: dict[str, str] = {}
        rebound: set[str] = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    self.imports[a.asname or a.name.split(".")[0]] = (
                        a.name if a.asname else a.name.split(".")[0]
                    )
            elif isinstance(n, ast.ImportFrom) and not n.level:
                for a in n.names:
                    self.imports[a.asname or a.name] = f"{n.module}.{a.name}"
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                rebound.add(n.name)
            elif isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load):
                rebound.add(n.id)
        for name in rebound:
            self.imports.pop(name, None)

    def _dotted(self, e: ast.expr) -> str:
        if isinstance(e, ast.Name):
            return self.imports.get(e.id, "")
        if isinstance(e, ast.Attribute):
            base = self._dotted(e.value)
            return f"{base}.{e.attr}" if base else ""
        return ""

    def value(self, e: ast.expr | None) -> bool:
        """True if evaluating e only looks names up and builds objects."""
        if e is None or isinstance(e, (ast.Constant, ast.Name)):
            return True
        if isinstance(e, ast.Attribute):
            return self.value(e.value)
        if isinstance(e, ast.Subscript):
            return self.value(e.value) and self.value(e.slice)
        if isinstance(e, (ast.Tuple, ast.List, ast.Set)):
            return all(self.value(x) for x in e.elts)
        if isinstance(e, ast.Dict):
            return all(k is not None and self.value(k) for k in e.keys) and all(
                self.value(v) for v in e.values
            )
        if isinstance(e, ast.UnaryOp):
            return not _is_not(e) and self.value(e.operand)
        if isinstance(e, ast.BinOp):
            return self.value(e.left) and self.value(e.right)
        if isinstance(e, ast.Lambda):
            return self._arguments(e.args)
        return _s8_kind(e, self.info) is not None  # list() and dict() are spellings of [] and {}

    def _arguments(self, args: ast.arguments) -> bool:
        return all(self.value(e) for e in _argument_expressions(args))

    def _known(self, e: ast.expr, names: frozenset[str]) -> bool:
        """True for a decorator in names, plain or called with simple arguments."""
        if isinstance(e, ast.Call):
            simple = all(self.value(a) for a in e.args) and all(
                k.arg is not None and self.value(k.value) for k in e.keywords
            )
            return simple and self._dotted(e.func) in names
        return self._dotted(e) in names

    def decorator(self, e: ast.expr, earlier: set[str]) -> bool:
        if isinstance(e, ast.Name) and e.id in _PURE_BUILTIN_DECORATORS:
            return self.info.builtin_ok(e.id)
        if isinstance(e, ast.Attribute) and e.attr in _ACCESSORS and isinstance(e.value, ast.Name):
            return e.value.id in earlier  # @x.setter, with the property x in this region
        return self._known(e, _PURE_DECORATORS)

    def function(self, fn: FunctionNode, earlier: set[str]) -> bool:
        return (
            self._arguments(fn.args)
            and self.value(fn.returns)
            and all(self.decorator(d, earlier) for d in fn.decorator_list)
        )

    def class_(self, c: ast.ClassDef) -> bool:
        """True unless a metaclass or decorator might read the order of the methods."""
        return all(self._known(d, _PURE_CLASS_DECORATORS) for d in c.decorator_list) and all(
            k.arg == "metaclass" and self._dotted(k.value) == "abc.ABCMeta" for k in c.keywords
        )


def _argument_expressions(args: ast.arguments) -> Iterator[ast.expr]:
    """Defaults and annotations: everything a parameter list evaluates."""
    yield from args.defaults
    yield from (d for d in args.kw_defaults if d is not None)
    for a in (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg):
        if a is not None and a.annotation is not None:
            yield a.annotation


def _names_used(fn: FunctionNode) -> Iterator[str]:
    """Names looked up when the ``def`` statement itself runs."""
    outer = [*fn.decorator_list, *_argument_expressions(fn.args)]
    if fn.returns is not None:
        outer.append(fn.returns)
    for e in outer:
        for n in ast.walk(e):
            if isinstance(n, ast.Name):
                yield n.id


def _containers(tree: ast.Module, purity: _Purity) -> Iterator[tuple[str, Sequence[ast.stmt]]]:
    """(path, body) of the module and of every class, in source order."""
    yield "", tree.body
    todo: list[tuple[str, ast.AST]] = [("", tree)]
    while todo:
        path, node = todo.pop()
        inner: list[tuple[str, ast.AST]] = []
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                sub = f"{path}.{child.name}" if path else child.name
                if purity.class_(child):
                    yield sub, child.body
                inner.append((sub, child))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inner.append((f"{path}.{child.name}" if path else child.name, child))
            elif not isinstance(child, ast.expr):
                inner.append((path, child))
        todo.extend(reversed(inner))


def find_regions(
    tree: ast.Module, info: Bindings | None = None, text: Text | None = None
) -> list[Region]:
    """Every region with at least two functions that may trade places.

    Given the text, a comment that stands on its own between two functions also
    ends a region, so that the functions under a heading stay under it.
    """
    info = info or Bindings(tree)
    purity = _Purity(tree, info)
    containers = list(_containers(tree, purity))
    # A function defined twice in one place has two bodies and only one rank.
    count = Counter(
        (path, st.name) for path, body in containers for st in body if isinstance(st, FunctionNode)
    )
    regions: list[Region] = []
    for path, body in containers:
        typed = _tied_by_type(body) if info.typed and path else set()
        for run in _runs(body, purity):
            tied = _tied(fn for _, fn in run) | typed
            part: list[Member] = []
            parts = [part]
            for i, fn in run:
                if part and text and _heading_between(text, part[-1].node, fn):
                    parts.append(part := [])
                free = count[path, fn.name] == 1 and fn.name not in tied
                part.append(Member(fn, i, free and not fixed_name(fn.name)))
            regions += [Region(path, tuple(p), body) for p in parts if sum(m.free for m in p) > 1]
    return regions


def _tied(run: Iterable[FunctionNode]) -> set[str]:
    """Functions that must stay in place because one ``def`` looks up another.

    In ``def f(x=g)``, f must not move above g, and g must not move below f.
    """
    uses = {fn.name: set(_names_used(fn)) for fn in run}
    users = {name for name, used in uses.items() if used & uses.keys()}
    return users | {name for used in uses.values() for name in used}


def _tied_by_type(body: Sequence[ast.stmt]) -> set[str]:
    """Methods that must stay in place because one gives an attribute its type.

    mypy takes the type from the first assignment in the text, and wants the
    annotation there. That is no concern for attributes that the class body or
    ``__init__`` sets.
    """
    names = {
        st.name: Names(st.body, first_param(st)) for st in body if isinstance(st, FunctionNode)
    }
    new = {a for n in names.values() for a in n.bound if a.startswith(".")} - attributes_of(body)
    users = ({f for f, n in names.items() if a in n.bound or a in n.used} for a in new)
    return {name for who in users if len(who) > 1 for name in who}


def _runs(body: Sequence[ast.stmt], purity: _Purity) -> Iterator[list[tuple[int, FunctionNode]]]:
    """Unbroken runs of functions whose ``def`` cannot notice its neighbours."""
    run: list[tuple[int, FunctionNode]] = []
    for i, st in enumerate(body):
        if isinstance(st, FunctionNode) and purity.function(st, {fn.name for _, fn in run}):
            run.append((i, st))
        elif run:
            yield run
            run = []
    if run:
        yield run


# --------------------------------------------------------------------------- #
# the text of a function, with the comments that belong to it
# --------------------------------------------------------------------------- #
def _first_line(T: Text, fn: FunctionNode) -> int:
    """First line of fn, counting decorators and comments directly above it."""
    first = own = min([fn.lineno, *(d.lineno for d in fn.decorator_list)])
    while first > 1 and T.is_comment(first - 1) and T.indent(first - 1) == T.indent(own):
        first -= 1
    if any(_PLACE_COMMENT.match(T.lines[ln - 1].strip()) for ln in range(first, own)):
        return own  # the comment marks this place, whichever function stands here
    return first


def _last_line(T: Text, fn: FunctionNode) -> int:
    return T.with_trailing_comments(fn.end_lineno or fn.lineno, T.indent(fn.lineno))


def _heading_between(T: Text, before: FunctionNode, after: FunctionNode) -> bool:
    return any(T.is_comment(ln) for ln in range(_last_line(T, before) + 1, _first_line(T, after)))


# --------------------------------------------------------------------------- #
# ranking
# --------------------------------------------------------------------------- #
def function_id(container: str, name: str) -> str:
    return f"order|{container}|{name}"


def rank(key: bytes, fid: str) -> bytes:
    """Where the key puts a function: they stand in ascending order of rank."""
    return hmac.digest(key, fid.encode("utf-8", "surrogatepass"), "sha256")


def sequences(tree: ast.Module, text: Text) -> list[list[str]]:
    """Function ids of every region, in the order they are written."""
    out: list[list[str]] = []
    for r in find_regions(tree, text=text):
        out += pieces([function_id(r.container, m.node.name) for m in r.free])
    return out


def pieces(ids: Sequence[str]) -> list[list[str]]:
    """One region as sequences that the statistics can handle."""
    parts = (list(ids[i : i + MAX_SEQUENCE]) for i in range(0, len(ids), MAX_SEQUENCE))
    return [p for p in parts if len(p) > 1]


def count_in_order(key: bytes, seqs: Iterable[Sequence[str]], count: Count) -> int:
    """How many functions stand in the order the key asks for."""
    return sum(count.of([rank(key, fid) for fid in seq]) for seq in seqs)


def distinct(files: Iterable[Sequence[Sequence[str]]]) -> list[list[str]]:
    """Sequences from many files, using every function id once.

    The key gives an id the same rank in every file, so files that share function
    names are not independent evidence. Longer sequences are taken first. That
    choice does not involve the key, so it does not bias the test.
    """
    used: set[str] = set()
    out: list[list[str]] = []
    for seq in sorted((s for f in files for s in f), key=lambda s: (-len(s), s)):
        fresh = [fid for fid in seq if fid not in used]
        used.update(fresh)
        if len(fresh) > 1:
            out.append(fresh)
    return out


# --------------------------------------------------------------------------- #
# embedding
# --------------------------------------------------------------------------- #
def reorder(
    T: Text, tree: ast.Module, by: Callable[[str], Any], only: int | None = None
) -> tuple[str, int]:
    """Source with every region sorted, and the number of functions moved.

    ``by`` maps a function id to its sort key. ``only`` picks a single region by
    number.
    """
    moves: list[_Move] = []
    regions = find_regions(tree, text=T)
    for r in regions if only is None else regions[only : only + 1]:
        ranks = [by(function_id(r.container, m.node.name)) for m in r.free]
        slots = [
            (T.line_start(_first_line(T, m.node)), T.line_start(_last_line(T, m.node) + 1))
            for m in r.free
        ]
        for slot, source in enumerate(sorted(range(len(slots)), key=ranks.__getitem__)):
            if slot != source:
                moves.append((*slots[slot], *slots[source]))
    return _apply(T.src, sorted(moves), 0, len(T.src)), len(moves)


def _apply(src: str, moves: Sequence[_Move], start: int, end: int) -> str:
    """The text from start to end with the moves inside it done. A function that
    moves can hold a class whose methods move as well."""
    out: list[str] = []
    for i in range(bisect_left(moves, (start,)), len(moves)):
        first, last, a, b = moves[i]
        if last > end:
            break
        if first >= start:
            # the text at a is itself a place, so look for moves after that
            out += [src[start:first], src[a], _apply(src, moves, a + 1, b)]
            start = last
    return "".join([*out, src[start:end]])


class _OrderedCanon(_Canon):
    """Canonical text in which the free functions of a region are sorted by name."""

    def __init__(self, tree: ast.Module, info: Bindings):
        super().__init__(info)
        self._swaps: dict[int, dict[int, int]] = {}
        for r in find_regions(tree, info):
            places = [m.index for m in r.free]
            by_name = sorted(r.free, key=lambda m: m.node.name)
            self._swaps.setdefault(id(r.body), {}).update(
                {place: m.index for place, m in zip(places, by_name, strict=True)}
            )

    def block(self, stmts: Sequence[ast.stmt]) -> list[str]:
        swaps = self._swaps.get(id(stmts))
        if swaps:
            stmts = [stmts[swaps.get(i, i)] for i in range(len(stmts))]
        return super().block(stmts)


def canonical_program(tree: ast.Module) -> str:
    """Like ``canonical_dump``, and also the same for every order of free functions."""
    return _OrderedCanon(tree, Bindings(tree)).node(tree)
