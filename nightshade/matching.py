"""Recognise the functions of the original in code that was renamed or reworked.

Without the original, functions are looked up by name, so renaming them hides
their order. But whoever holds the key also has the original. Its functions can
be told apart by what they do: the words in their strings, the numbers, the
methods and builtins they call. A function in the suspicious code that clearly
resembles one function of the original takes that function's id, and its sites
are read under the ids they had there (see ``alignment``).

The matching never sees the key, and it ignores where functions stand. A wrong
match therefore only adds noise. It cannot make unmarked code look marked, not
even if the marked copy itself is used as the original.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .alignment import Layout, Shared, Survey
from .core import Site
from .order import FunctionNode, distinct, find_regions, function_id, pieces
from .text import TOO_DEEP, Text, describe_error, read

MIN_SIMILARITY = 0.05  # cosine; below this two functions are simply different
MARGIN = 1.2  # the best match must beat the runner-up by this factor
_ROUNDS = 6
_COMMON = 300  # features in more functions than this are not used to find candidates

_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")

Profile = dict[str, float]
Places = dict[str, list[int]]  # site positions, by the shape of the site

# Syntax that a rewrite is likely to keep.
_TELLING = (
    *(ast.operator, ast.Subscript, ast.Lambda, ast.Raise, ast.Try, ast.With),
    *(ast.Yield, ast.YieldFrom, ast.Await, ast.Return, ast.Dict),
)


@dataclass(frozen=True)
class _Known:
    """A function of the original."""

    name: str
    path: str  # with the classes and functions around it
    file: int
    fid: str
    region: int | None  # None if the function is never moved
    sites: Places


def _words(prefix: str, text: str) -> list[str]:
    return [f"{prefix}:{w.lower()}" for w in _WORD.findall(text)[:200]]


def _features(fn: FunctionNode) -> Counter[str]:
    """What a function is made of, leaving out layout and spelling."""
    out: Counter[str] = Counter(_words("name", fn.name))
    docs = set()
    for n in ast.walk(fn):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body:
            first = n.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docs.add(id(first.value))
        if isinstance(n, ast.Constant):
            if isinstance(n.value, str) and id(n) not in docs:
                out.update(_words("text", n.value))
            elif isinstance(n.value, (int, float)) and not isinstance(n.value, bool):
                out[f"number:{n.value!r:.40}"] += 1
        elif isinstance(n, ast.Attribute):
            out[f"attribute:{n.attr}"] += 1
        elif isinstance(n, ast.Name):
            out[f"identifier:{n.id}"] += 1
        elif isinstance(n, ast.arg):
            out[f"identifier:{n.arg}"] += 1
        elif isinstance(n, ast.keyword) and n.arg:
            out[f"keyword:{n.arg}"] += 1
        elif isinstance(n, _TELLING):
            out[f"syntax:{type(n).__name__}"] += 1
    args = fn.args
    out[f"arguments:{len(args.posonlyargs) + len(args.args) + len(args.kwonlyargs)}"] += 1
    return out


def _functions(tree: ast.AST) -> list[FunctionNode]:
    found = [n for n in ast.walk(tree) if isinstance(n, FunctionNode)]
    return sorted(found, key=lambda fn: (fn.lineno, fn.col_offset))


def _paths(tree: ast.AST) -> dict[int, str]:
    """Dotted path of every function, by the id of its node."""
    out: dict[int, str] = {}
    todo: list[tuple[ast.AST, str]] = [(tree, "")]
    while todo:
        node, path = todo.pop()
        for child in ast.iter_child_nodes(node):
            inner = path
            if isinstance(child, (FunctionNode, ast.ClassDef)):
                inner = f"{path}.{child.name}"
                if isinstance(child, FunctionNode):
                    out[id(child)] = inner
            todo.append((child, inner))
    return out


def _places(survey: Survey, functions: list[FunctionNode]) -> tuple[list[Places], Places]:
    """The sites of each function, and those outside all of them."""
    number = {id(fn): i for i, fn in enumerate(functions)}
    inside: list[Places] = [{} for _ in functions]
    outside: Places = {}
    for n, (site, owner) in enumerate(zip(survey.sites, survey.owner, strict=True)):
        places = outside if owner is None else inside[number[id(owner)]]
        places.setdefault(site.base, []).append(n)
    return inside, outside


class Original:
    """The original source, given as (name, code) pairs.

    Files that cannot be read are listed in ``skipped``. Pass
    ``reorder=False`` if the copy was marked that way.
    """

    def __init__(self, files: Iterable[tuple[str, str]], reorder: bool = True):
        self.skipped: list[dict[str, str]] = []
        self.functions: list[_Known] = []
        self._layouts: list[Layout] = []
        self._outside: list[Places] = []  # per file, the sites outside all functions
        features: list[Counter[str]] = []
        regions = 0
        for file, code in files:
            try:
                src, tree = read(code)
                found = find_regions(tree, text=Text(src, tree))
                survey = Survey(tree)
            except (SyntaxError, ValueError) as exc:
                self.skipped.append({"file": file, "error": describe_error(exc)})
                continue
            except (RecursionError, MemoryError):
                self.skipped.append({"file": file, "error": TOO_DEEP})
                continue
            free: dict[int, tuple[str, int]] = {}
            for region in found:
                for m in region.free:
                    free[id(m.node)] = (function_id(region.container, m.node.name), regions)
                regions += 1
            functions, paths = _functions(tree), _paths(tree)
            inside, outside = _places(survey, functions)
            for fn, sites in zip(functions, inside, strict=True):
                fid, number = free.get(id(fn), ("", None))
                known = _Known(fn.name, paths[id(fn)], len(self._layouts), fid, number, sites)
                self.functions.append(known)
                features.append(_features(fn))
            self._layouts.append(Layout(survey, found, reorder))
            self._outside.append(outside)
        self._seen = Counter(f for fs in features for f in fs)
        self._profiles = [self._weigh(fs) for fs in features]
        self._norms = [_norm(profile) for profile in self._profiles]
        self._index: defaultdict[str, list[int]] = defaultdict(list)
        for i, profile in enumerate(self._profiles):
            for f in profile:
                if self._seen[f] <= _COMMON:
                    self._index[f].append(i)

    @property
    def empty(self) -> bool:
        """True if there is nothing here that a key could mark."""
        return not self.functions and not any(layout.bases for layout in self._layouts)

    @property
    def movable(self) -> int:
        """How many different functions the key can put in order."""
        return len({known.fid for known in self.functions if known.region is not None})

    def _weigh(self, features: Counter[str]) -> Profile:
        """Rare features say more about which function this is."""
        return {
            f: (1 + math.log(times)) * math.log((len(self.functions) + 1) / (self._seen[f] + 0.5))
            for f, times in features.items()
        }

    def match_index(self, tree: ast.AST) -> dict[int, int]:
        """Which function here is which function of the original, by position.

        A function that has been recognised helps to recognise the ones that call
        it, so the search is repeated with the names found so far translated back.
        """
        here = [(fn.name, _features(fn)) for fn in _functions(tree)]
        found: dict[int, int] = {}  # position here -> position in the original
        for _ in range(_ROUNDS):
            taken = set(found.values())
            names = {here[r][0]: self.functions[i].name for r, i in found.items()}
            rows: dict[int, dict[int, float]] = {}
            columns: defaultdict[int, dict[int, float]] = defaultdict(dict)
            for r, (_, features) in enumerate(here):
                if r in found:
                    continue
                profile = self._weigh(_translate(features, names))
                norm = _norm(profile)
                near = {i for f in profile for i in self._index.get(f, ())} - taken
                rows[r] = {
                    i: _cosine(profile, self._profiles[i], norm * self._norms[i]) for i in near
                }
                for i, s in rows[r].items():
                    columns[i][r] = s
            fresh = {
                r: best
                for r, row in rows.items()
                for best in [_clear_winner(row)]
                if best is not None and _clear_winner(columns[best]) == r
            }
            if not fresh:
                break
            found |= fresh
        self._same_path(tree, found)
        return dict(sorted(found.items()))

    def _main_file(self, found: dict[int, int]) -> int | None:
        files = Counter(self.functions[i].file for i in found.values())
        return min(files, key=lambda f: (-files[f], f)) if files else None

    def _same_path(self, tree: ast.AST, found: dict[int, int]) -> None:
        """Add functions too plain to recognise that still have their old name."""
        paths = _paths(tree)
        here: defaultdict[str, list[int]] = defaultdict(list)
        for r, fn in enumerate(_functions(tree)):
            here[paths[id(fn)]].append(r)
        file, taken = self._main_file(found), set(found.values())
        there: defaultdict[str, list[int]] = defaultdict(list)
        for i, known in enumerate(self.functions):
            if known.path in here and file in (None, known.file):
                there[known.path].append(i)
        for path, originals in there.items():
            if len(here[path]) == len(originals) == 1:
                r, i = here[path][0], originals[0]
                if r not in found and i not in taken:
                    found[r] = i

    def compare(self, tree: ast.AST) -> tuple[list[list[str]], list[Site], list[Shared]]:
        """The evidence in ``tree``: function ids as ``order.sequences`` gives them,
        the sites here, and which of them are sites of the original."""
        matches = self.match_index(tree)
        by_region: defaultdict[int, list[str]] = defaultdict(list)
        for known in (self.functions[i] for i in matches.values()):
            if known.region is not None:
                by_region[known.region].append(known.fid)
        order = distinct([[p for ids in by_region.values() for p in pieces(ids)]])

        survey = Survey(tree)
        inside, rest = _places(survey, _functions(tree))
        shared: dict[int, Shared] = {}

        def of(file: int) -> Shared:
            return shared.setdefault(file, Shared(self._layouts[file]))

        for r, i in matches.items():
            known = self.functions[i]
            of(known.file).pairs += _pair(known.sites, inside[r], self._layouts[known.file].scored)
        for r, places in enumerate(inside):
            if r not in matches:
                _merge(rest, places)
        file = self._main_file(matches)
        if file is None:
            file = self._most_alike(survey.sites)
        if file is not None:
            theirs: Places = {shape: list(ns) for shape, ns in self._outside[file].items()}
            for i in {*self._in_file(file)} - {*matches.values()}:
                _merge(theirs, self.functions[i].sites)
            of(file).groups += [(theirs[s], sorted(ns)) for s, ns in rest.items() if s in theirs]
        return order, survey.sites, list(shared.values())

    def _in_file(self, file: int) -> Iterator[int]:
        return (i for i, known in enumerate(self.functions) if known.file == file)

    def _most_alike(self, sites: list[Site]) -> int | None:
        """The original file that has most sites in common with these."""
        ours = Counter(s.base for s in sites)
        common = [(ours & Counter(layout.bases)).total() for layout in self._layouts]
        return common.index(max(common)) if any(common) else None


def _pair(theirs: Places, ours: Places, scored: list[bool]) -> list[tuple[int, int]]:
    """Which site is which, inside one function.

    Sites with the same shape are paired in order. If a rewrite changed some
    shapes, sites of one kind are still paired if there are as many as before.
    """
    pairs = [pair for s, ns in ours.items() for pair in zip(theirs.get(s, ()), ns, strict=False)]
    done, used = {a for a, _ in pairs}, {b for _, b in pairs}
    left: defaultdict[str, tuple[list[int], list[int]]] = defaultdict(lambda: ([], []))
    for side, places in enumerate((theirs, ours)):
        for shape, ns in places.items():
            for n in ns:
                if n not in (used if side else done) and (side or scored[n]):
                    left[shape.partition("|")[0]][side].append(n)
    for a, b in left.values():
        if len(a) == len(b):
            pairs += zip(sorted(a), sorted(b), strict=True)
    return pairs


def _merge(into: Places, places: Places) -> None:
    for shape, ns in places.items():
        into.setdefault(shape, []).extend(ns)


def _translate(features: Counter[str], names: dict[str, str]) -> Counter[str]:
    out: Counter[str] = Counter()
    for f, times in features.items():
        kind, _, name = f.partition(":")
        if kind in ("identifier", "attribute") and name in names:
            f = f"{kind}:{names[name]}"
        out[f] += times
    return out


def _norm(profile: Profile) -> float:
    return math.sqrt(sum(w * w for w in profile.values()))


def _cosine(a: Profile, b: Profile, norm: float) -> float:
    small, large = sorted((a, b), key=len)
    return sum(w * large.get(f, 0.0) for f, w in small.items()) / norm if norm else 0.0


def _clear_winner(scores: dict[int, float]) -> int | None:
    """The best candidate, or None if it is poor or another is about as good."""
    if not scores:
        return None
    first, *rest = sorted(scores, key=scores.__getitem__, reverse=True)[:2]
    good = scores[first] >= MIN_SIMILARITY
    return first if good and (not rest or scores[first] >= MARGIN * scores[rest[0]]) else None
