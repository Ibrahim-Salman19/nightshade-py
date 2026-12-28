"""Embed Nightshade-Py fingerprints by editing source text in place.

The AST is used to find sites, but each edit goes into the original text, so
comments, blank lines and formatting stay as the author wrote them. After every
batch of edits the file is parsed again and its canonical AST is compared with
the original's. Any edit that would change the program is rolled back.
"""

from __future__ import annotations

import ast
import re
import time
from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from typing import Any

from .core import (
    Bindings,
    Site,
    SiteCollector,
    active,
    canonical_dump,
    collect_sites,
)
from .detection import order_report, site_row
from .keys import commitment, marking_key_bytes
from .order import canonical_program, rank, sequences
from .order import reorder as reorder_functions
from .text import (
    TOO_DEEP,
    UNREADABLE,
    Edit,
    SourceError,
    Text,
    compiles,
    join,
    parse,
    read,
    restore,
    splice,
)

# --------------------------------------------------------------------------- #
# flips: each returns an edit, or None if the site cannot be edited cleanly
# --------------------------------------------------------------------------- #
_LOOSE = (ast.IfExp, ast.Lambda, ast.NamedExpr, ast.Yield, ast.YieldFrom)
_NOT_IN = re.compile(r"\bnot\s+in\b")
_IS_NOT = re.compile(r"\bis\s+not\b")
_IN = re.compile(r"\bin\b")
_IS = re.compile(r"\bis\b")
_COMPARE_FLIPS: dict[type, tuple[re.Pattern[str], str]] = {
    ast.NotIn: (_NOT_IN, "in"),
    ast.IsNot: (_IS_NOT, "is"),
    ast.In: (_IN, "not in"),
    ast.Is: (_IS, "is not"),
}


def _operand(T: Text, e: ast.expr) -> str:
    """The text of e, in parentheses if it might not stand alone elsewhere."""
    seg = T.seg(e)
    return f"({seg})" if isinstance(e, _LOOSE) or "\n" in seg else seg


def _negated(T: Text, test: ast.expr) -> str | None:
    """The text of the opposite test."""
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        rule = _COMPARE_FLIPS.get(type(test.ops[0]))
        if rule:
            a, b = T.span(test)
            _, left_end = T.span(test.left)
            right_start, _ = T.span(test.comparators[0])
            op = T.src[left_end:right_start]
            if "#" in op:
                return None
            new_op, n = rule[0].subn(rule[1], op, count=1)
            return T.src[a:left_end] + new_op + T.src[right_start:b] if n else None
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _operand(T, test.operand)
    seg = T.seg(test)
    wrap = isinstance(test, (ast.BoolOp, *_LOOSE)) or "\n" in seg
    return f"not ({seg})" if wrap else f"not {seg}"


def _flip_s2(T: Text, s: Site) -> Edit | None:
    """Swap the operands where they stand, so parentheses and comments survive."""
    n = s.node
    assert isinstance(n, ast.IfExp)
    test = _negated(T, n.test)
    if test is None:
        return None
    (a, b), (ba, bb), (ta, tb), (oa, ob) = map(T.span, (n, n.body, n.test, n.orelse))
    src = T.src
    body, orelse = _operand(T, n.body), _operand(T, n.orelse)
    return T.edit(a, b, join(src[a:ba], orelse, src[bb:ta], test, src[tb:oa], body, src[ob:b]))


def _flip_s4(T: Text, s: Site) -> Edit | None:
    n = s.node
    assert isinstance(n, (ast.List, ast.Tuple))
    a, b = T.span(n)
    t = T.src[a:b]
    if isinstance(n, ast.Tuple):
        # The node includes the tuple's own parentheses, if it has any: `in 1, 2` does not.
        first, _ = T.span(n.elts[0])
        inner = t[1:-1] if first > a and t.endswith(")") else t
        if len(n.elts) == 1 and inner.endswith(","):
            inner = inner[:-1]  # (1,) reads better as [1] than as [1,]
        return T.edit(a, b, "[" + inner + "]")
    if len(n.elts) == 1:  # a one-tuple needs its comma
        _, last = T.span(n.elts[0])
        tail = T.src[last : b - 1]
        code = re.sub(r"#[^\n]*", "", tail)
        if "," not in code:
            if ")" in code:  # a parenthesised element: put the comma after it
                if "#" in tail:
                    return None
                return T.edit(a, b, "(" + t[1:-1] + ",)")
            return T.edit(a, b, "(" + T.src[a + 1 : last] + "," + tail + ")")
    return T.edit(a, b, "(" + t[1:-1] + ")")


def _colon(T: Text, node: ast.If) -> int | None:
    """Offset of the colon that ends `if test:`."""
    _, j = T.span(node.test)
    while j < len(T.src) and T.src[j] != ":":
        if T.src[j] not in " \t)\\\n":
            return None
        j += 1
    return j if j < len(T.src) else None


_ELSE = re.compile(r"[ \t]*else[ \t]*:")
# Comments that tools attach to the exact line they are on.
_LINE_DIRECTIVE = re.compile(r"#.*\b(noqa|type:|pyright:|mypy:|pylint:|ruff:|nosec|fmt:|no branch)")


def _find_else(T: Text, node: ast.If, ind: str) -> int | None:
    for ln in range((node.body[-1].end_lineno or 0) + 1, node.orelse[0].lineno):
        if _ELSE.match(T.lines[ln - 1]) and T.indent(ln) == ind:
            return ln
    return None


def _flip_s1(T: Text, s: Site) -> Edit | None:
    """Negate the test and swap the two blocks, each with the comments it owns."""
    node = s.node
    assert isinstance(node, ast.If)
    ind = T.indent(node.lineno)
    colon, test = _colon(T, node), _negated(T, node.test)
    if colon is None or test is None:
        return None
    header_line = T.line_of(colon)
    if node.body[0].lineno <= header_line:
        return None
    el = _find_else(T, node, ind)
    if el is None or node.orelse[0].lineno <= el:
        return None
    if T.indent(node.body[0].lineno) != T.indent(node.orelse[0].lineno):
        return None
    for ln in range((node.body[-1].end_lineno or 0) + 1, el):
        if T.is_comment(ln) and not T.deeper(ln, ind):
            return None  # a comment about the else branch, outside both blocks
    match = _ELSE.match(T.lines[el - 1])
    assert match
    else_head, else_tail = match.group(), T.lines[el - 1][match.end() :]
    header_tail = T.src[colon + 1 : T.line_start(header_line + 1)]
    if _LINE_DIRECTIVE.search(header_tail) or _LINE_DIRECTIVE.search(else_tail):
        return None
    last = T.with_trailing_comments(node.orelse[-1].end_lineno or 0, ind)
    start = T.line_start(node.lineno)
    ta, tb = T.span(node.test)
    return (
        start,
        T.line_start(last + 1),
        "".join(
            (
                join(T.src[start:ta], test, T.src[tb : colon + 1]),
                else_tail,
                T.rows(el + 1, last),
                else_head,
                header_tail,
                T.rows(header_line + 1, el - 1),
            )
        ),
    )


def _flip_s3(T: Text, s: Site) -> Edit | None:
    return _flatten_else(T, s) if s.bit else _add_else(T, s)


def _flatten_else(T: Text, s: Site) -> Edit | None:
    node = s.node
    assert isinstance(node, ast.If)
    ind, orelse = T.indent(node.lineno), node.orelse
    if len(orelse) == 1 and isinstance(orelse[0], ast.If):
        p, _ = T.span(orelse[0])
        if T.src.startswith("elif", p):
            return p, p + 4, "if"
    el = _find_else(T, node, ind)
    if el is None or orelse[0].lineno <= el:
        return None
    last = T.with_trailing_comments(orelse[-1].end_lineno or 0, ind)
    inner = T.indent(orelse[0].lineno)
    if inner == ind or not inner.startswith(ind) or T.touches_string(el + 1, last):
        return None
    match = _ELSE.match(T.lines[el - 1])
    assert match
    comment = T.lines[el - 1][match.end() :].strip()
    if _LINE_DIRECTIVE.search(comment):
        return None
    out = [f"{ind}{comment}\n"] if comment else []
    for ln in range(el + 1, last + 1):
        text = T.lines[ln - 1]
        if text.startswith(inner):
            out.append(ind + text[len(inner) :])
        elif not text.strip():
            out.append(text)
        elif T.is_comment(ln):
            out.append(ind + text.lstrip(" \t"))
        else:
            return None
    return T.line_start(el), T.line_start(last + 1), "".join(out)


def _add_else(T: Text, s: Site) -> Edit | None:
    node = s.node
    assert isinstance(node, ast.If)
    assert s.block is not None
    ind, rest = T.indent(node.lineno), s.block[s.index + 1 :]
    head = rest[0]
    if len(rest) == 1 and isinstance(head, ast.If) and T.indent(head.lineno) == ind:
        p, _ = T.span(head)
        if p == T.line_start(head.lineno) + len(ind):
            return p, p, "el"
    first = min([head.lineno, *(d.lineno for d in getattr(head, "decorator_list", []))])
    if T.indent(first) != ind:
        return None
    for ln in range((node.body[-1].end_lineno or 0) + 1, first):
        if T.is_comment(ln) and T.indent(ln) == ind:
            first = ln  # the comment introduces the code that moves
            break
    last = T.with_trailing_comments(rest[-1].end_lineno or 0, ind)
    if T.touches_string(first, last):
        return None
    unit = "\t" if ind.endswith("\t") else "    "
    if T.deeper(node.body[0].lineno, ind):
        unit = T.indent(node.body[0].lineno)[len(ind) :]
    out = [f"{ind}else:\n"]
    for text in T.lines[first - 1 : last]:
        out.append(unit + text if text.strip() else text)
    return T.line_start(first), T.line_start(last + 1), "".join(out)


def _flip(T: Text, s: Site) -> Edit | None:
    try:
        if s.kind == "S1":
            return _flip_s1(T, s)
        if s.kind == "S2":
            return _flip_s2(T, s)
        if s.kind == "S3":
            return _flip_s3(T, s)
        if s.kind == "S4":
            return _flip_s4(T, s)
        a, b = T.span(s.node)
        if s.kind == "S6":
            return T.edit(a, b, "pass" if s.bit else "...")
        if s.kind == "S7":
            return T.edit(a, b, "return" if s.bit else "return None")
        if s.shape.startswith("list"):
            return T.edit(a, b, "[]" if s.bit else "list()")
        return T.edit(a, b, "{}" if s.bit else "dict()")
    except (IndexError, ValueError):  # positions that do not fit the text
        return None


# --------------------------------------------------------------------------- #
# embedding
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _Planned:
    """An edit and the site it sets."""

    edit: Edit
    sid: str


class _Marker:
    """Rewrites sites until they carry their key bits, verifying as it goes.

    ``src``, ``tree`` and ``sites`` always describe text that has been verified.
    """

    def __init__(
        self,
        src: str,
        tree: ast.Module,
        sites: list[Site],
        key: bytes,
        deadline: float | None = None,
        compile_each: bool = False,
    ):
        self.src, self.tree, self.sites = src, tree, sites
        self.key, self.deadline, self.compile_each = key, deadline, compile_each
        self.info = Bindings(tree)
        self.canon = canonical_dump(tree, self.info)
        self.sids = sorted(s.sid for s in sites)
        self.skip: set[str] = set()

    def out_of_time(self) -> bool:
        return self.deadline is not None and time.monotonic() > self.deadline

    def run(self) -> None:
        """Set every site that can be set."""
        for _ in range(len(self.sites) + 1):  # every round settles at least one site
            text = Text(self.src, self.tree)
            batch = self._plan(text)
            if not batch or self.out_of_time():
                return
            batch = self._check_functions(text, batch)
            self._keep_valid(
                batch,
                lambda ps: self._verify(
                    splice(self.src, [p.edit for p in ps]), {p.sid for p in ps}
                ),
            )

    def _plan(self, text: Text) -> list[_Planned]:
        """One edit per unset site, leaving out edits that overlap another."""
        planned: list[_Planned] = []
        for s in active(self.sites):
            if s.bit != s.target and s.sid not in self.skip:
                edit = _flip(text, s)
                if edit is None:
                    self.skip.add(s.sid)
                else:
                    planned.append(_Planned(edit, s.sid))
        planned.sort(key=lambda p: (p.edit[0], -p.edit[1]))
        batch: list[_Planned] = []
        end = -1
        for p in planned:  # nested edits wait for the next round
            if p.edit[0] >= end:
                batch.append(p)
                end = max(p.edit[1], p.edit[0] + 1)
        return batch

    def _keep_valid(
        self, batch: list[_Planned], valid: Callable[[list[_Planned]], bool]
    ) -> list[_Planned]:
        """The part of batch that is valid together, halving to isolate bad edits."""

        def settle(accepted: list[_Planned], part: list[_Planned]) -> list[_Planned]:
            if not part or self.out_of_time():
                return accepted
            if valid(accepted + part):
                return accepted + part
            if len(part) == 1:
                self.skip.add(part[0].sid)
                return accepted
            mid = len(part) // 2
            return settle(settle(accepted, part[:mid]), part[mid:])

        return settle([], batch)

    def _check_functions(self, text: Text, batch: list[_Planned]) -> list[_Planned]:
        """Weed out edits that fail inside their own function.

        Only an optimisation: checking a function is much cheaper than checking
        the file, and _verify still has the last word on the whole file.
        """
        spans = _outer_functions(self.tree)
        starts = [first for first, _ in spans]

        def owner(first: int, last: int) -> int:
            """Index of the function that holds these lines, or -1."""
            i = bisect_right(starts, first) - 1
            return i if i >= 0 and last <= spans[i][1] else -1

        edits: dict[int, list[_Planned]] = {}
        for p in batch:
            a, b, _ = p.edit
            edits.setdefault(owner(text.line_of(a), text.line_of(max(a, b - 1))), []).append(p)
        sites: dict[int, list[Site]] = {}
        for s in self.sites:
            sites.setdefault(owner(s.line, s.line), []).append(s)

        out = edits.pop(-1, [])
        for i, inside in edits.items():
            a, b = text.line_start(spans[i][0]), text.line_start(spans[i][1] + 1)
            out += self._check_function(text.src[a:b], a, sites[i], inside)
        return out

    def _check_function(
        self, source: str, offset: int, sites: list[Site], batch: list[_Planned]
    ) -> list[_Planned]:
        before = self._outline(source)
        if before is None or before[1] != [(s.kind, s.shape, s.bit) for s in sites]:
            return batch  # not a self-contained fragment: leave it to _verify

        def valid(ps: list[_Planned]) -> bool:
            flipped = {p.sid for p in ps}
            edits = [(p.edit[0] - offset, p.edit[1] - offset, p.edit[2]) for p in ps]
            wanted = [(s.kind, s.shape, s.bit ^ (s.sid in flipped)) for s in sites]
            return self._outline(splice(source, edits)) == (before[0], wanted)

        return self._keep_valid(batch, valid)

    def _outline(self, fragment: str) -> tuple[str, list[tuple[str, str, int]]] | None:
        """Canonical text and sites of a function cut out of the module."""
        if fragment[:1] in (" ", "\t"):
            fragment = "if 1:\n" + fragment
        try:
            tree = parse(fragment)
            sites = SiteCollector(tree, self.info).run()
            return canonical_dump(tree, self.info), [(s.kind, s.shape, s.bit) for s in sites]
        except UNREADABLE:
            return None

    def _verify(self, src: str, wanted: set[str]) -> bool:
        """Adopt src if it is the same program and every wanted site has its bit."""
        try:
            tree = parse(src)
            if canonical_dump(tree) != self.canon:
                return False
            sites = collect_sites(tree, self.key)
        except UNREADABLE:
            return False
        if sorted(s.sid for s in sites) != self.sids:
            return False
        if any(s.bit != s.target for s in sites if s.sid in wanted):
            return False
        if self.compile_each and not compiles(src):
            return False
        self.src, self.tree, self.sites = src, tree, sites
        return True


def _outer_functions(tree: ast.AST) -> list[tuple[int, int]]:
    """Line ranges, decorators included, of functions not inside another function."""
    out: list[tuple[int, int]] = []
    todo: list[ast.AST] = [tree]
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            first = min([n.lineno, *(d.lineno for d in n.decorator_list)])
            out.append((first, n.end_lineno or n.lineno))
        elif not isinstance(n, ast.expr):
            todo.extend(ast.iter_child_nodes(n))
    return sorted(out)


def _set_order(src: str, tree: ast.Module, key: bytes) -> tuple[str, ast.Module, int]:
    """Put the functions in the key's order, keeping only moves that check out."""
    canon, compiled = canonical_program(tree), None
    by = partial(rank, key)

    def valid(new: str) -> ast.Module | None:
        nonlocal compiled
        try:
            moved_tree = parse(new)
            if canonical_program(moved_tree) != canon:
                return None
        except UNREADABLE:
            return None
        if compiled is None:
            compiled = compiles(src)
        return moved_tree if not compiled or compiles(new) else None

    new, moved = reorder_functions(Text(src, tree), tree, by)
    if not moved:
        return src, tree, 0
    if new_tree := valid(new):
        return new, new_tree, moved
    total = 0
    for i in range(len(sequences(tree, Text(src, tree)))):  # isolate the region that fails
        new, moved = reorder_functions(Text(src, tree), tree, by, only=i)
        if moved and (new_tree := valid(new)):
            src, tree, total = new, new_tree, total + moved
    return src, tree, total


def embed(
    code: str, key: str, time_budget: float | None = None, reorder: bool = True
) -> dict[str, Any]:
    """Return the marked source plus a report.

    Raises SyntaxError if the code does not parse, SourceError if it cannot be
    analysed and InvalidKey if the key must not be used for marking.

    The mark has two parts: the spelling at every site, and the order of
    neighbouring functions. The second is what survives a rewrite by a language
    model. ``reorder=False`` leaves functions where they are.

    With time_budget (seconds), embedding stops early and returns what it has
    marked so far. Every accepted edit is already verified, so the partial
    result is still equivalent.
    """
    deadline = time.monotonic() + time_budget if time_budget else None
    kb = marking_key_bytes(key)
    original, original_tree = read(code)
    try:
        src, tree, moved = original, original_tree, 0
        if reorder and (deadline is None or time.monotonic() < deadline):
            src, tree, moved = _set_order(src, tree, kb)
        sites = collect_sites(tree, kb)
        before = {s.sid: s.bit for s in sites}
        marker = _Marker(src, tree, sites, kb, deadline)
        marker.run()
        if marker.src != src and not compiles(marker.src) and compiles(src):
            # An edit parses but does not compile. This is rare, so the cost of
            # compiling after every edit is only paid when it happens.
            marker = _Marker(src, tree, sites, kb, deadline, compile_each=True)
            marker.run()
        same = canonical_program(marker.tree) == canonical_program(original_tree)
        order = sequences(marker.tree, Text(marker.src, marker.tree))
    except (RecursionError, MemoryError) as exc:
        raise SourceError(TOO_DEEP) from exc

    final = list(active(marker.sites))
    rows = [
        {
            **site_row(s),
            "target": s.target,
            "before": before[s.sid],
            "after": s.bit,
            "flipped": before[s.sid] != s.bit,
        }
        for s in final
    ]
    return {
        "marked": code if marker.src == original else restore(marker.src, code),
        "n_sites": len(final),
        "n_set": sum(1 for s in final if s.bit == s.target),
        "n_flipped": sum(1 for r in rows if r["flipped"]),
        "order": {**order_report(kb, order), "moved": moved},
        "equivalent": same,
        "commitment": commitment(key),
        "sites": rows,
    }


def equivalent(original: str, marked: str) -> bool:
    """True if `marked` is `original` up to Nightshade's equivalence rewrites."""
    return canonical_program(read(original)[1]) == canonical_program(read(marked)[1])
