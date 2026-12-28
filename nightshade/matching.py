"""Recognise renamed functions by comparing them with the original source.

The order channel looks functions up by name, so renaming them hides the mark.
But whoever holds the key also has the original. Its functions can be told apart
by what they do: the words in their strings, the numbers, the methods and
builtins they call. A function in the suspicious code that clearly resembles one
function of the original takes that function's id.

The matching never sees the key, and it ignores where functions stand. A wrong
match therefore only adds noise. It cannot make unmarked code look marked, not
even if the marked copy itself is used as the original.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from .order import FunctionNode, distinct, find_regions, function_id, pieces
from .text import TOO_DEEP, Text, describe_error, read

MIN_SIMILARITY = 0.05  # cosine; below this two functions are simply different
MARGIN = 1.2  # the best match must beat the runner-up by this factor
_ROUNDS = 6
_COMMON = 300  # features in more functions than this are not used to find candidates

_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")

Profile = dict[str, float]

# Syntax that a rewrite is likely to keep.
_TELLING = (
    *(ast.operator, ast.Subscript, ast.Lambda, ast.Raise, ast.Try, ast.With),
    *(ast.Yield, ast.YieldFrom, ast.Await, ast.Return, ast.Dict),
)


@dataclass(frozen=True)
class _Known:
    """A function of the original."""

    name: str
    fid: str
    region: int | None  # None if the function is never moved
    profile: Profile
    norm: float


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


class Original:
    """The functions of the original source, given as (name, code) pairs.

    Files that cannot be read are listed in ``skipped``.
    """

    def __init__(self, files: Iterable[tuple[str, str]]):
        self.skipped: list[dict[str, str]] = []
        raw: list[tuple[str, str, int | None, Counter[str]]] = []
        regions = 0
        for file, code in files:
            try:
                src, tree = read(code)
                found = find_regions(tree, text=Text(src, tree))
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
            for fn in _functions(tree):
                fid, number = free.get(id(fn), ("", None))
                raw.append((fn.name, fid, number, _features(fn)))
        self._seen = Counter(f for *_, features in raw for f in features)
        self._total = len(raw)
        self.functions = [
            _Known(name, fid, number, profile, _norm(profile))
            for name, fid, number, features in raw
            for profile in [self._weigh(features)]
        ]
        self._index: defaultdict[str, list[int]] = defaultdict(list)
        for i, known in enumerate(self.functions):
            for f in known.profile:
                if self._seen[f] <= _COMMON:
                    self._index[f].append(i)

    @property
    def movable(self) -> int:
        """How many different functions the key can put in order."""
        return len({known.fid for known in self.functions if known.region is not None})

    def _weigh(self, features: Counter[str]) -> Profile:
        """Rare features say more about which function this is."""
        return {
            f: (1 + math.log(times)) * math.log((self._total + 1) / (self._seen[f] + 0.5))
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
                rows[r] = {i: _cosine(profile, norm, self.functions[i]) for i in near}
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
        return dict(sorted(found.items()))

    def sequences(self, tree: ast.AST) -> list[list[str]]:
        """Like ``order.sequences``, with functions recognised by what they do."""
        by_region: defaultdict[int, list[str]] = defaultdict(list)
        for known in (self.functions[i] for i in self.match_index(tree).values()):
            if known.region is not None:
                by_region[known.region].append(known.fid)
        return distinct([[p for ids in by_region.values() for p in pieces(ids)]])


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


def _cosine(profile: Profile, norm: float, known: _Known) -> float:
    small, large = sorted((profile, known.profile), key=len)
    dot = sum(w * large.get(f, 0.0) for f, w in small.items())
    return dot / (norm * known.norm) if norm and known.norm else 0.0


def _clear_winner(scores: dict[int, float]) -> int | None:
    """The best candidate, or None if it is poor or another is about as good."""
    if not scores:
        return None
    first, *rest = sorted(scores, key=scores.__getitem__, reverse=True)[:2]
    good = scores[first] >= MIN_SIMILARITY
    return first if good and (not rest or scores[first] >= MARGIN * scores[rest[0]]) else None
