"""Which sites of a rewritten copy are sites of the original?

A site id counts repetitions: the third bare ``return`` of a file is number
three. If somebody moves a function, adds one or drops one, the numbers shift
and later bits are read under the wrong id. A rewrite also brings sites of its
own, which carry no mark and only add noise.

With the original at hand both problems go away. The order of functions in the
marked copy follows from the key, so ``Layout`` can work out the id every site
of the original had there. A site in a recognised function is then read under
the id of its counterpart in the original, wherever the function stands now, and
sites without a counterpart are left out.

Which sites are compared never depends on the key. The ids do, through the ranks
of the functions, but ranks and bits are unrelated outputs of the HMAC. So under
any other key every bit is still a fair coin.
"""

from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

from .core import Site, SiteCollector
from .order import Region, function_id, rank

_Slot = tuple[int, int]  # region, place in the region


class Survey:
    """The sites of a module, and the innermost function each one stands in."""

    def __init__(self, tree: ast.AST):
        collector = SiteCollector(tree)
        self.sites: list[Site] = collector.run()
        self.events = collector.functions
        self.owner: list[ast.AST | None] = []
        inside: list[ast.AST | None] = [None]
        for node, at, enters in self.events:
            self.owner += [inside[-1]] * (at - len(self.owner))
            if enters:
                inside.append(node)
            else:
                inside.pop()
        self.owner += [None] * (len(self.sites) - len(self.owner))


class Layout:
    """The sites of an original file, and their ids once a key has marked it."""

    def __init__(self, survey: Survey, regions: Sequence[Region], reorder: bool = True):
        self.bases = [s.base for s in survey.sites]
        self.scored = [not s.inert for s in survey.sites]
        self._reorder = reorder
        self._regions = [[function_id(r.container, m.node.name) for m in r.free] for r in regions]
        slots = {
            id(m.node): (number, place)
            for number, r in enumerate(regions)
            for place, m in enumerate(r.free)
        }
        # The file as a list of sites and slots; every slot holds such a list too.
        self._file: list[int | _Slot] = []
        self._functions: dict[_Slot, list[int | _Slot]] = {}
        inside, done = [self._file], 0
        for node, at, enters in survey.events:
            inside[-1].extend(range(done, at))
            done = at
            slot = slots.get(id(node))
            if slot is None:
                continue
            if enters:
                inside[-1].append(slot)
                inside.append(self._functions.setdefault(slot, []))
            else:
                inside.pop()
        self._file.extend(range(done, len(self.bases)))
        self._last: tuple[bytes, list[int]] | None = None

    def numbers(self, key: bytes) -> list[int]:
        """For every site, how many with the same shape precede it in the marked copy."""
        last = self._last
        if last and last[0] == key:
            return last[1]
        order = []
        for fids in self._regions:
            ranks = [rank(key, fid) if self._reorder else b"" for fid in fids]
            order.append(sorted(range(len(fids)), key=ranks.__getitem__))
        seen: Counter[str] = Counter()
        out = [0] * len(self.bases)

        def walk(items: Sequence[int | _Slot]) -> None:
            for item in items:
                if isinstance(item, int):
                    out[item] = seen[self.bases[item]]
                    seen[self.bases[item]] += 1
                else:
                    region, place = item
                    walk(self._functions[region, order[region][place]])

        walk(self._file)
        self._last = key, out
        return out


@dataclass
class Shared:
    """Sites of one original file that were found again, as positions in both."""

    layout: Layout
    pairs: list[tuple[int, int]] = field(default_factory=list)  # original, here
    # Sites of one shape outside the recognised functions. They are paired in the
    # order they have in the marked copy, which depends on the key.
    groups: list[tuple[list[int], list[int]]] = field(default_factory=list)

    def ids(self, key: bytes) -> list[tuple[str, int]]:
        """(site id in the marked copy, position here) of every shared site."""
        numbers, layout = self.layout.numbers(key), self.layout
        pairs = list(self.pairs)
        for theirs, ours in self.groups:
            pairs += zip(sorted(theirs, key=numbers.__getitem__), ours, strict=False)
        return [(f"{layout.bases[a]}|{numbers[a]}", b) for a, b in pairs if layout.scored[a]]
