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
from dataclasses import dataclass, field
from typing import TypedDict
from zlib import crc32

from .alignment import Layout, Shared, Survey
from .core import Site
from .order import FunctionNode, distinct, find_regions, function_id, pieces
from .text import TOO_DEEP, Text, describe_error, read

MIN_SIMILARITY = 0.05  # cosine; below this two functions are simply different
MARGIN = 1.2  # a clear winner beats the runner-up by this factor
_LEAST = 0.02  # leftovers are paired if they are at least this similar
_ROUNDS = 6
_HOME = 2.0  # how much more a function counts that is in the expected class
_UNKNOWN = 0.3  # weight of features that the original does not have
_SURE = 0.5  # share of clear matches in code that surely stems from the original
_SAME_WORD = 0.4  # how often a new word must stand where an old one was (Dice)
_COMMON = 300  # features in more functions than this say too little and cost too much

_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")

Profile = dict[str, float]
Places = dict[str, list[int]]  # site positions, by the shape of the site

# Kinds of features that change when something is renamed.
_NAMES = ("attribute:", "identifier:")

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
    """What a function is made of, leaving out layout and spelling.

    A mark must not change any of this. Otherwise functions that happen to be
    spelled like the marked ones would be matched with them more often, which
    would bias the test if a marked copy is used as the original.
    """
    out: Counter[str] = Counter(_words("name", fn.name))
    docs, empty = set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and not n.args + n.keywords:
            empty.add(id(n.func))  # dict() may also be spelled {}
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
            if id(n) not in empty or n.id not in ("dict", "list"):
                out[f"identifier:{n.id}"] += 1
        elif isinstance(n, ast.arg):
            out[f"identifier:{n.arg}"] += 1
        elif isinstance(n, ast.keyword) and n.arg:
            out[f"keyword:{n.arg}"] += 1
        elif isinstance(n, _TELLING) and not (isinstance(n, ast.Dict) and not n.keys):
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


@dataclass(frozen=True)
class Compared:
    """What code has in common with the original."""

    order: list[list[str]]  # function ids, one list per region, as written here
    shared: list[Shared]  # which sites here are sites of the original
    names: list[Recognised] = field(default_factory=list)


class Recognised(TypedDict):
    """A function and the one in the original that it was taken for."""

    line: int
    name: str
    original: str
    file: str  # of the original
    clear: bool  # False if this is the best guess for what was left over


class Original:
    """The original source, given as (name, code) pairs.

    Files that cannot be read are listed in ``skipped``. Pass
    ``reorder=False`` if the copy was marked that way.
    """

    def __init__(self, files: Iterable[tuple[str, str]], reorder: bool = True):
        self.skipped: list[dict[str, str]] = []
        self.functions: list[_Known] = []
        self._files: list[str] = []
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
            self._files.append(file)
            self._layouts.append(Layout(survey, found, reorder))
            self._outside.append(outside)
        self._homes = [(known.file, known.path.rpartition(".")[0]) for known in self.functions]
        self._seen = Counter(f for fs in features for f in fs)
        self._profiles = [self._weigh(fs) for fs in features]
        self._norms = [_norm(profile) for profile in self._profiles]
        self._index: defaultdict[str, list[tuple[int, float]]] = defaultdict(list)
        for i, (profile, norm) in enumerate(zip(self._profiles, self._norms, strict=True)):
            for f, weight in profile.items():
                self._index[f].append((i, weight / norm))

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
            f: (1 + math.log(times))
            * math.log((len(self.functions) + 1) / (self._seen[f] + 0.5))
            * (1 if self._seen[f] else _UNKNOWN)
            for f, times in features.items()
            if self._seen[f] <= _COMMON
        }

    def match_index(self, tree: ast.AST) -> dict[int, int]:
        """Which function here is which function of the original, by position."""
        return self._match(tree)[1]

    def _match(self, tree: ast.AST) -> tuple[dict[int, int], dict[int, int]]:
        """The functions that were clearly recognised, and those with guesses added.

        What has been recognised helps to recognise the rest: the names it was
        given, the words that took the place of others, and the class it is in.
        So the search is repeated, each time from the beginning, until nothing
        changes. In the end the functions left over are paired as well as possible.
        """
        functions, paths = _functions(tree), _paths(tree)
        here = [_features(fn) for fn in functions]
        homes = [paths[id(fn)].rpartition(".")[0] for fn in functions]
        found: dict[int, int] = {}  # position here -> position in the original
        read_as: list[Counter[str]] = []
        for _ in range(_ROUNDS):
            words = self._dictionary(functions, here, found)
            before, read_as = read_as, [_translate(features, words) for features in here]
            if not before:
                alike = [self._compare(features) for features in read_as]
            else:
                for r, (old, new) in enumerate(zip(before, read_as, strict=True)):
                    if old != new:
                        alike[r] = self._compare(new)
            rows = self._expect(alike, homes, found)
            previous, found = found, _mutual(rows)
            if found == previous:
                break
        self._same_path(tree, found)
        guessed = dict(found)
        self._leftovers(rows, [paths[id(fn)] for fn in functions], guessed)
        return found, guessed

    def _compare(self, features: Counter[str]) -> dict[int, float]:
        """The functions of the original that resemble this one (cosine)."""
        profile = self._weigh(features)
        norm = _norm(profile)
        out: defaultdict[int, float] = defaultdict(float)
        for f in sorted(profile):  # always added up in the same order
            for i, share in self._index.get(f, ()):
                out[i] += share * profile[f] / norm
        return out

    def _expect(
        self, alike: list[dict[int, float]], homes: list[str], found: dict[int, int]
    ) -> list[dict[int, float]]:
        """Raise the similarity to functions of the class that the others in the
        same class come from."""
        moves: defaultdict[str, Counter[tuple[int, str]]] = defaultdict(Counter)
        for r, i in found.items():
            moves[homes[r]][self._homes[i]] += 1
        rows = []
        for row, home in zip(alike, homes, strict=True):
            moved = moves[home]
            factor = {origin: 1 + _HOME * n / moved.total() for origin, n in moved.items()}
            rows.append({i: s * factor.get(self._homes[i], 1) for i, s in row.items()})
        return rows

    def _dictionary(
        self, functions: list[FunctionNode], here: list[Counter[str]], found: dict[int, int]
    ) -> dict[str, str]:
        """Features here that stand for others in the original, because a rewrite
        renamed them: known from the functions recognised so far, or learned from
        words that keep turning up in the place of the same old word."""
        out: dict[str, str] = {}
        together: defaultdict[str, Counter[str]] = defaultdict(Counter)
        ours: Counter[str] = Counter()
        theirs: Counter[str] = Counter()
        for r, i in found.items():
            for kind in _NAMES:
                out[kind + functions[r].name] = kind + self.functions[i].name
            new = [f for f in here[r] if f.startswith(_NAMES) and f not in self._seen]
            old = [f for f in self._profiles[i] if f.startswith(_NAMES) and f not in here[r]]
            ours.update(new)
            theirs.update(old)
            for f in new:
                kind = f.partition(":")[0]
                together[f].update(g for g in old if g.partition(":")[0] == kind)
        for f, others in together.items():
            fit = {g: 2 * n / (ours[f] + theirs[g]) for g, n in others.items() if n > 1}
            if fit and f not in out:
                best = min(fit, key=lambda g: (-fit[g], g))
                if fit[best] >= _SAME_WORD:
                    out[f] = best
        return out

    def _leftovers(
        self, rows: list[dict[int, float]], paths: list[str], found: dict[int, int]
    ) -> None:
        """Pair what is left, best first.

        A wrong pair costs the test about as much as a missing one, so it pays to
        guess. Ties are broken by a hash of the names. Breaking them by position
        would carry the order of the original over to unrelated code.
        """
        taken = set(found.values())
        pairs = [
            (-score, crc32(f"{paths[r]}|{self.functions[i].path}".encode()), r, i)
            for r, row in enumerate(rows)
            if r not in found
            for i, score in row.items()
            if score >= _LEAST and i not in taken
        ]
        for _, _, r, i in sorted(pairs):
            if r not in found and i not in taken:
                found[r] = i
                taken.add(i)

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

    def compare(self, tree: ast.AST) -> tuple[list[Site], Compared, Compared]:
        """The sites in ``tree``, what it has in common with the original, and the
        part of that which should count if ``tree`` is one file of many.

        Most files of a large tree may have nothing to do with the original. The
        guesses made there would drown the evidence in the others.
        """
        found, guessed = self._match(tree)
        functions, survey = _functions(tree), Survey(tree)
        best = self._evidence(guessed, functions, survey)
        paths = _paths(tree)
        for r, i in sorted(guessed.items(), key=lambda pair: functions[pair[0]].lineno):
            fn, known = functions[r], self.functions[i]
            best.names.append(
                {
                    "line": fn.lineno,
                    "name": paths[id(fn)][1:],
                    "original": known.path[1:],
                    "file": self._files[known.file],
                    "clear": r in found,
                }
            )
        if len(found) >= _SURE * len(functions):
            return survey.sites, best, best
        return survey.sites, best, self._evidence(found, functions, survey, guess=False)

    def _evidence(
        self,
        matches: dict[int, int],
        functions: list[FunctionNode],
        survey: Survey,
        guess: bool = True,
    ) -> Compared:
        by_region: defaultdict[int, list[str]] = defaultdict(list)
        for known in (self.functions[i] for _, i in sorted(matches.items())):
            if known.region is not None:
                by_region[known.region].append(known.fid)
        order = distinct([[p for ids in by_region.values() for p in pieces(ids)]])

        inside, rest = _places(survey, functions)
        shared: dict[int, Shared] = {}

        def of(file: int) -> Shared:
            return shared.setdefault(file, Shared(self._layouts[file]))

        for r, i in matches.items():
            known = self.functions[i]
            of(known.file).pairs += _pair(known.sites, inside[r], self._layouts[known.file].scored)
        if not guess:
            return Compared(order, list(shared.values()))
        # Sites outside the recognised functions: go by their shape.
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
        return Compared(order, list(shared.values()))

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


def _translate(features: Counter[str], words: dict[str, str]) -> Counter[str]:
    out: Counter[str] = Counter()
    for f, times in features.items():
        out[words.get(f, f)] += times
    return out


def _mutual(rows: list[dict[int, float]]) -> dict[int, int]:
    """Pairs in which each is the clear winner for the other."""
    columns: defaultdict[int, dict[int, float]] = defaultdict(dict)
    for r, row in enumerate(rows):
        for i, score in row.items():
            columns[i][r] = score
    return {
        r: best
        for r, row in enumerate(rows)
        for best in [_clear_winner(row)]
        if best is not None and _clear_winner(columns[best]) == r
    }


def _norm(profile: Profile) -> float:
    return math.sqrt(sum(w * w for w in profile.values()))


def _clear_winner(scores: dict[int, float]) -> int | None:
    """The best candidate, or None if it is poor or another is about as good."""
    if not scores:
        return None
    first, *rest = sorted(scores, key=scores.__getitem__, reverse=True)[:2]
    good = scores[first] >= MIN_SIMILARITY
    return first if good and (not rest or scores[first] >= MARGIN * scores[rest[0]]) else None
