"""Embed and detect Nightshade-Py fingerprints by editing source text in place.

The AST is used to find sites, but each edit goes into the original text, so
comments, blank lines and formatting stay as the author wrote them. After every
batch of edits the file is parsed again and its canonical AST is compared with
the original's. Any edit that would change the program is rolled back.
"""

from __future__ import annotations

import ast
import hashlib
import re
import time
import warnings
from bisect import bisect_right
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from .core import (
    KIND_NAMES,
    Bindings,
    Site,
    SiteCollector,
    active,
    canonical_dump,
    collect_sites,
    key_bit,
)
from .keys import commitment, key_bytes, marking_key_bytes
from .stats import (
    WEAK_ONE_IN,
    Evidence,
    binom_pvalue,
    combine,
    critical_k,
    detected,
    majority_votes,
    verdict,
)

Edit = tuple[int, int, str]  # replace source[start:end] with text

_UNREADABLE = (SyntaxError, ValueError, RecursionError, MemoryError)


class SourceError(ValueError):
    """The source cannot be analysed, for example because it is nested too deeply."""


# --------------------------------------------------------------------------- #
# reading source
# --------------------------------------------------------------------------- #
def normalize(code: str) -> str:
    """Source as Python's tokenizer sees it: no BOM, LF endings, final newline."""
    src = code.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if src and not src.endswith("\n"):
        src += "\n"
    return src


def _restore(marked: str, original: str) -> str:
    """Give marked text the BOM, line endings and final newline of the original."""
    if not original.endswith(("\n", "\r")):
        marked = marked.removesuffix("\n")
    crlf = original.count("\r\n")
    if crlf and crlf * 2 >= original.count("\n"):
        marked = marked.replace("\n", "\r\n")
    return "\ufeff" + marked if original.startswith("\ufeff") else marked


def _parse(src: str) -> ast.Module:
    """ast.parse, without printing warnings about the user's own code."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(src)


def _compiles(src: str) -> bool:
    """True if the compiler accepts src. It rejects more than the parser does.

    Compiling does not run anything.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compile(src, "<nightshade>", "exec", dont_inherit=True)
        return True
    except (*_UNREADABLE, OverflowError):
        return False


def _analyse(code: str, key: bytes) -> tuple[str, ast.Module, list[Site]]:
    """Normalised source, tree and sites. Raises SyntaxError or SourceError."""
    src = normalize(code)
    try:
        tree = _parse(src)
        return src, tree, collect_sites(tree, key)
    except (RecursionError, MemoryError) as exc:
        raise SourceError("the code is nested too deeply to analyse") from exc


# --------------------------------------------------------------------------- #
# text addressed by AST positions
# --------------------------------------------------------------------------- #
def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _join(*parts: str) -> str:
    """Concatenate, adding a space where two words would otherwise fuse."""
    out = ""
    for p in parts:
        out += " " + p if out and p and _is_word(out[-1]) and _is_word(p[0]) else p
    return out


class _Text:
    """Source text addressed by the (line, UTF-8 column) positions the AST uses."""

    def __init__(self, src: str, tree: ast.AST):
        self.src = src
        self.tree = tree
        self.lines = [part + "\n" for part in src.split("\n")]
        if not self.lines[-1].strip("\n"):
            self.lines.pop()  # src ends with a newline, so nothing follows it
        self.starts, pos = [], 0
        for ln in self.lines:
            self.starts.append(pos)
            pos += len(ln)
        self.starts.append(pos)
        self._string_lines: set[int] | None = None

    def off(self, lineno: int, col_bytes: int) -> int:
        line = self.lines[lineno - 1]
        if not line.isascii():
            col_bytes = len(line.encode()[:col_bytes].decode("utf-8", "ignore"))
        return self.starts[lineno - 1] + col_bytes

    def span(self, node: Any) -> tuple[int, int]:
        return (
            self.off(node.lineno, node.col_offset),
            self.off(node.end_lineno, node.end_col_offset),
        )

    def seg(self, node: ast.AST) -> str:
        a, b = self.span(node)
        return self.src[a:b]

    def line_start(self, lineno: int) -> int:
        return self.starts[lineno - 1]

    def line_of(self, offset: int) -> int:
        return bisect_right(self.starts, offset)

    def rows(self, first: int, last: int) -> str:
        """Lines first..last, inclusive."""
        return "".join(self.lines[first - 1 : last])

    def indent(self, lineno: int) -> str:
        ln = self.lines[lineno - 1]
        return ln[: len(ln) - len(ln.lstrip(" \t"))]

    def is_comment(self, lineno: int) -> bool:
        return self.lines[lineno - 1].lstrip(" \t").startswith("#")

    def deeper(self, lineno: int, ind: str) -> bool:
        own = self.indent(lineno)
        return own != ind and own.startswith(ind)

    def with_trailing_comments(self, last: int, ind: str) -> int:
        """Extend a block's last line over comments still indented inside it."""
        end = last
        for ln in range(last + 1, len(self.lines) + 1):
            if self.is_comment(ln):
                if not self.deeper(ln, ind):
                    break
                end = ln
            elif self.lines[ln - 1].strip():
                break
        return end

    def touches_string(self, first: int, last: int) -> bool:
        """True if a line in the range sits inside a multi-line string.

        Re-indenting such a line would change the string.
        """
        if self._string_lines is None:
            self._string_lines = set()
            for n in ast.walk(self.tree):
                text = isinstance(n, ast.JoinedStr) or type(n).__name__ == "TemplateStr"
                if text or (isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes))):
                    self._string_lines.update(
                        range(n.lineno + 1, (n.end_lineno or n.lineno) + 1)  # type: ignore[attr-defined]
                    )
        return not self._string_lines.isdisjoint(range(first, last + 1))

    def edit(self, a: int, b: int, new: str) -> Edit:
        """Replace [a, b), adding a space where words would fuse (`return[]`)."""
        if new and a and _is_word(self.src[a - 1]) and _is_word(new[0]):
            new = " " + new
        if new and b < len(self.src) and _is_word(self.src[b]) and _is_word(new[-1]):
            new += " "
        return a, b, new


def _splice(src: str, edits: Iterable[Edit]) -> str:
    out, pos = [], 0
    for a, b, new in sorted(edits):
        out += [src[pos:a], new]
        pos = b
    out.append(src[pos:])
    return "".join(out)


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


def _operand(T: _Text, e: ast.expr) -> str:
    """The text of e, in parentheses if it might not stand alone elsewhere."""
    seg = T.seg(e)
    return f"({seg})" if isinstance(e, _LOOSE) or "\n" in seg else seg


def _negated(T: _Text, test: ast.expr) -> str | None:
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


def _flip_s2(T: _Text, s: Site) -> Edit | None:
    """Swap the operands where they stand, so parentheses and comments survive."""
    n = s.node
    assert isinstance(n, ast.IfExp)
    test = _negated(T, n.test)
    if test is None:
        return None
    (a, b), (ba, bb), (ta, tb), (oa, ob) = map(T.span, (n, n.body, n.test, n.orelse))
    src = T.src
    body, orelse = _operand(T, n.body), _operand(T, n.orelse)
    return T.edit(a, b, _join(src[a:ba], orelse, src[bb:ta], test, src[tb:oa], body, src[ob:b]))


def _flip_s4(T: _Text, s: Site) -> Edit | None:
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


def _colon(T: _Text, node: ast.If) -> int | None:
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


def _find_else(T: _Text, node: ast.If, ind: str) -> int | None:
    for ln in range((node.body[-1].end_lineno or 0) + 1, node.orelse[0].lineno):
        if _ELSE.match(T.lines[ln - 1]) and T.indent(ln) == ind:
            return ln
    return None


def _flip_s1(T: _Text, s: Site) -> Edit | None:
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
                _join(T.src[start:ta], test, T.src[tb : colon + 1]),
                else_tail,
                T.rows(el + 1, last),
                else_head,
                header_tail,
                T.rows(header_line + 1, el - 1),
            )
        ),
    )


def _flip_s3(T: _Text, s: Site) -> Edit | None:
    return _flatten_else(T, s) if s.bit else _add_else(T, s)


def _flatten_else(T: _Text, s: Site) -> Edit | None:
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


def _add_else(T: _Text, s: Site) -> Edit | None:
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


def _flip(T: _Text, s: Site) -> Edit | None:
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
            text = _Text(self.src, self.tree)
            batch = self._plan(text)
            if not batch or self.out_of_time():
                return
            batch = self._check_functions(text, batch)
            self._keep_valid(
                batch,
                lambda ps: self._verify(
                    _splice(self.src, [p.edit for p in ps]), {p.sid for p in ps}
                ),
            )

    def _plan(self, text: _Text) -> list[_Planned]:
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

    def _check_functions(self, text: _Text, batch: list[_Planned]) -> list[_Planned]:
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
            return self._outline(_splice(source, edits)) == (before[0], wanted)

        return self._keep_valid(batch, valid)

    def _outline(self, fragment: str) -> tuple[str, list[tuple[str, str, int]]] | None:
        """Canonical text and sites of a function cut out of the module."""
        if fragment[:1] in (" ", "\t"):
            fragment = "if 1:\n" + fragment
        try:
            tree = _parse(fragment)
            sites = SiteCollector(tree, self.info).run()
            return canonical_dump(tree, self.info), [(s.kind, s.shape, s.bit) for s in sites]
        except _UNREADABLE:
            return None

    def _verify(self, src: str, wanted: set[str]) -> bool:
        """Adopt src if it is the same program and every wanted site has its bit."""
        try:
            tree = _parse(src)
            if canonical_dump(tree) != self.canon:
                return False
            sites = collect_sites(tree, self.key)
        except _UNREADABLE:
            return False
        if sorted(s.sid for s in sites) != self.sids:
            return False
        if any(s.bit != s.target for s in sites if s.sid in wanted):
            return False
        if self.compile_each and not _compiles(src):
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


def embed(code: str, key: str, time_budget: float | None = None) -> dict[str, Any]:
    """Return the marked source plus a per-site report.

    Raises SyntaxError if the code does not parse, SourceError if it cannot be
    analysed and InvalidKey if the key must not be used for marking.

    With time_budget (seconds), embedding stops early and returns what it has
    marked so far. Every accepted edit is already verified, so the partial
    result is still equivalent.
    """
    deadline = time.monotonic() + time_budget if time_budget else None
    kb = marking_key_bytes(key)
    src, tree, sites = _analyse(code, kb)
    before = {s.sid: s.bit for s in sites}
    try:
        marker = _Marker(src, tree, sites, kb, deadline)
        marker.run()
        if marker.src != src and not _compiles(marker.src) and _compiles(src):
            # An edit parses but does not compile. This is rare, so the cost of
            # compiling after every edit is only paid when it happens.
            marker = _Marker(src, tree, sites, kb, deadline, compile_each=True)
            marker.run()
    except (RecursionError, MemoryError) as exc:
        raise SourceError("the code is nested too deeply to analyse") from exc

    final = list(active(marker.sites))
    rows = [
        {
            **_site_row(s),
            "target": s.target,
            "before": before[s.sid],
            "after": s.bit,
            "flipped": before[s.sid] != s.bit,
        }
        for s in final
    ]
    return {
        "marked": code if marker.src == src else _restore(marker.src, code),
        "n_sites": len(final),
        "n_set": sum(1 for s in final if s.bit == s.target),
        "n_flipped": sum(1 for r in rows if r["flipped"]),
        "equivalent": canonical_dump(marker.tree) == marker.canon,
        "commitment": commitment(key),
        "sites": rows,
    }


# --------------------------------------------------------------------------- #
# detection
# --------------------------------------------------------------------------- #
def _site_row(s: Site) -> dict[str, Any]:
    return {"line": s.line, "kind": s.kind, "kind_name": KIND_NAMES[s.kind]}


def _score(k: int, n: int) -> dict[str, Any]:
    p = binom_pvalue(k, n)
    return {"n": n, "k": k, "p": p, "verdict": verdict(p, n), "detected": detected(p, n)}


def detect(code: str, key: str, with_control: bool = True) -> dict[str, Any]:
    """Score how strongly one file carries the fingerprint of `key`.

    Raises SyntaxError or SourceError if the code cannot be read.
    """
    _, _, sites = _analyse(code, key_bytes(key))
    scored = list(active(sites))
    out = _score(sum(s.bit == s.target for s in scored), len(scored))
    out["sites"] = [
        {**_site_row(s), "bit": s.bit, "target": s.target, "match": s.bit == s.target}
        for s in scored
    ]
    if with_control:
        out["control"] = wrong_key_control([(s.sid, s.bit) for s in scored], key, out["k"])
    return out


def detect_many(
    files: Iterable[tuple[str, str]], key: str, with_control: bool = True
) -> dict[str, Any]:
    """Score a whole tree, given (name, code) pairs.

    ``n``, ``k`` and ``pooled_p`` count one majority vote per distinct site id,
    because the same id in two files always gets the same key bit. ``p`` also
    considers the best single file, so one copied file in a large unrelated tree
    is found too, and is corrected for the number of files tried.
    """
    kb = key_bytes(key)
    rows: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    evidence: list[list[Evidence]] = []
    for name, code in files:
        try:
            _, _, sites = _analyse(code, kb)
        except (SyntaxError, ValueError) as exc:
            skipped.append({"file": name, "error": describe_error(exc)})
            continue
        scored = list(active(sites))
        k = sum(s.bit == s.target for s in scored)
        rows.append({"file": name, "n": len(scored), "k": k, "p": binom_pvalue(k, len(scored))})
        evidence.append([(s.sid, s.bit) for s in scored])

    votes = majority_votes(evidence)
    n, k = len(votes), sum(key_bit(kb, sid) == bit for sid, bit in votes)
    pooled_p = binom_pvalue(k, n)
    tested = [r for r in rows if r["n"]]
    p = combine(pooled_p, [r["p"] for r in tested])
    support = max([n, *(r["n"] for r in tested)])
    out: dict[str, Any] = {
        "n": n,
        "k": k,
        "pooled_p": pooled_p,
        "p": p,
        "verdict": verdict(p, support),
        "detected": detected(p, support),
        "files": rows,
        "skipped": skipped,
    }
    if with_control:
        out["control"] = wrong_key_control(votes, key, k)
    return out


def describe_error(exc: Exception) -> str:
    """A one-line message about unreadable source, safe to show to a user."""
    if isinstance(exc, SyntaxError):
        where = f" (line {exc.lineno})" if exc.lineno else ""
        return f"SyntaxError: {exc.msg}{where}"
    return str(exc) or type(exc).__name__


def wrong_key_control(evidence: Sequence[Evidence], key: str, real_k: int) -> dict[str, Any]:
    """Score the same sites under many wrong keys: the detector's measured null.

    One wrong key is a single coin-flip draw and can land high by luck. Many
    keys show what chance looks like for this exact code, and how often a wrong
    key would wrongly reach p < 0.05 (it should be about 5%).
    Keys are derived from the real key, so results are reproducible.
    """
    n = len(evidence)
    n_keys = max(100, min(1000, 200_000 // max(n, 1)))
    base = hashlib.sha256(key_bytes(key)).hexdigest()[:16]
    ks = sorted(
        sum(key_bit(kb, sid) == bit for sid, bit in evidence)
        for kb in (f"control:{i}:{base}".encode() for i in range(n_keys))
    )
    weak = critical_k(n, WEAK_ONE_IN)
    med = ks[n_keys // 2]
    p_med = binom_pvalue(med, n)
    return {
        "n": n,
        "k": med,  # the median wrong key
        "p": p_med,
        "verdict": verdict(p_med, n),
        "keys": n_keys,
        "k_max": ks[-1],
        "frac_p05": sum(k >= weak for k in ks) / n_keys,
        # share of wrong keys scoring at least as well as the real key
        "p_empirical": (sum(k >= real_k for k in ks) + 1) / (n_keys + 1),
    }


def equivalent(original: str, marked: str) -> bool:
    """True if `marked` is `original` up to Nightshade's equivalence rewrites."""
    return canonical_dump(_parse(normalize(original))) == canonical_dump(_parse(normalize(marked)))
