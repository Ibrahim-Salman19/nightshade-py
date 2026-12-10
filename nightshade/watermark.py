"""Embed and detect Nightshade-Py fingerprints by editing source text in place.

The AST is used to find sites, but each edit goes into the original text, so
comments, blank lines and formatting stay as the author wrote them. After every
edit the file is parsed again and its canonical AST is compared with the
original's. Any edit that would change the program is rolled back.
"""
from __future__ import annotations

import ast
import hashlib
import hmac
import re

from .core import (
    KIND_NAMES,
    Site,
    _is_neg,
    binom_pvalue,
    canonical_dump,
    collect_sites,
    verdict,
)


# --------------------------------------------------------------------------- #
# text helpers
# --------------------------------------------------------------------------- #
def normalize(code: str) -> str:
    src = code.replace("\r\n", "\n").replace("\r", "\n")
    if src and not src.endswith("\n"):
        src += "\n"
    return src


class _Text:
    def __init__(self, src: str):
        self.src = src
        parts = src.split("\n")
        self.lines = [p + "\n" for p in parts[:-1]] + ([parts[-1]] if parts[-1] else [])
        self.starts, pos = [], 0
        for ln in self.lines:
            self.starts.append(pos)
            pos += len(ln)
        self.starts.append(pos)

    def off(self, lineno: int, col_bytes: int) -> int:
        line = self.lines[lineno - 1]
        return self.starts[lineno - 1] + len(line.encode()[:col_bytes].decode("utf-8", "ignore"))

    def span(self, node) -> tuple[int, int]:
        return self.off(node.lineno, node.col_offset), self.off(node.end_lineno, node.end_col_offset)

    def seg(self, node) -> str:
        a, b = self.span(node)
        return self.src[a:b]

    def line_start(self, lineno: int) -> int:
        return self.starts[lineno - 1]

    def indent(self, lineno: int) -> str:
        ln = self.lines[lineno - 1]
        return ln[: len(ln) - len(ln.lstrip(" \t"))]

    def line_of(self, offset: int) -> int:
        lo, hi = 0, len(self.starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1


def _string_lines(tree) -> set[int]:
    """Lines that sit *inside* a multi-line string; re-indenting them would change it."""
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.Constant, ast.JoinedStr)) and getattr(n, "end_lineno", None):
            if n.end_lineno > n.lineno and (isinstance(n, ast.JoinedStr) or isinstance(n.value, (str, bytes))):
                out.update(range(n.lineno + 1, n.end_lineno + 1))
    return out


def _replace(src: str, a: int, b: int, new: str):
    """An edit: replace src[a:b] with new. Kept as a triple so edits can be batched."""
    return (a, b, new)


# --------------------------------------------------------------------------- #
# negation of a test, in text
# --------------------------------------------------------------------------- #
_NEEDS_PAREN_FOR_NOT = (ast.BoolOp, ast.IfExp, ast.Lambda, ast.NamedExpr)


def _negated_test_text(T: _Text, test: ast.expr, in_ifexp: bool) -> str:
    seg = T.seg(test)
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        left_end = T.off(test.left.end_lineno, test.left.end_col_offset)
        comp_start = T.off(test.comparators[0].lineno, test.comparators[0].col_offset)
        a, _ = T.span(test)
        mid = T.src[left_end:comp_start]
        op = test.ops[0]
        repl = None
        if isinstance(op, ast.NotIn):
            repl = re.sub(r"\bnot\s+in\b", "in", mid, count=1)
        elif isinstance(op, ast.IsNot):
            repl = re.sub(r"\bis\s+not\b", "is", mid, count=1)
        elif isinstance(op, ast.In):
            repl = re.sub(r"\bin\b", "not in", mid, count=1)
        elif isinstance(op, ast.Is):
            repl = re.sub(r"\bis\b", "is not", mid, count=1)
        if repl is not None:
            return T.src[a:left_end] + repl + T.src[comp_start : T.span(test)[1]]
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        inner = T.seg(test.operand)
        wrap = "\n" in inner or (in_ifexp and isinstance(test.operand, (ast.IfExp, ast.Lambda, ast.NamedExpr)))
        return f"({inner})" if wrap else inner
    wrap = isinstance(test, _NEEDS_PAREN_FOR_NOT) or "\n" in seg
    return f"not ({seg})" if wrap else f"not {seg}"


# --------------------------------------------------------------------------- #
# flips: each returns the new source, or None if this site cannot be edited safely
# --------------------------------------------------------------------------- #
def _flip_simple(T: _Text, s: Site):
    n = s.node
    a, b = T.span(n)
    if s.kind == "S8":
        name = s.shape[:4]
        new = (("[]" if name == "list" else "{}") if s.bit else ("list()" if name == "list" else "dict()"))
        return _replace(T.src, a, b, new)
    if s.kind == "S7":
        return _replace(T.src, a, b, "return" if s.bit else "return None")
    if s.kind == "S6":
        return _replace(T.src, a, b, "pass" if s.bit else "...")
    if s.kind == "S4":
        t = T.src[a:b]
        if s.bit:  # tuple -> list
            if t.startswith("(") and t.endswith(")"):
                return _replace(T.src, a, b, "[" + t[1:-1] + "]")
            return _replace(T.src, a, b, "[" + t + "]")
        if not (t.startswith("[") and t.endswith("]")):
            return None
        if len(n.elts) == 1:
            return _replace(T.src, a, b, "(" + T.seg(n.elts[0]) + ",)")
        return _replace(T.src, a, b, "(" + t[1:-1] + ")")
    if s.kind == "S2":
        def part(e):
            t = T.seg(e)
            return f"({t})" if isinstance(e, (ast.IfExp, ast.Lambda, ast.NamedExpr)) or "\n" in t else t
        test = _negated_test_text(T, n.test, in_ifexp=True)
        if isinstance(n.test, (ast.IfExp, ast.Lambda, ast.NamedExpr)) and not test.startswith(("(", "not (")):
            test = f"({test})"
        return _replace(T.src, a, b, f"{part(n.orelse)} if {test} else {part(n.body)}")
    return None


_ELSE_RE = re.compile(r"^[ \t]*else[ \t]*:")


def _colon_line(T: _Text, node: ast.If) -> int | None:
    j = T.off(node.test.end_lineno, node.test.end_col_offset)
    src = T.src
    while j < len(src) and src[j] != ":":
        if src[j] not in " \t)\\\n":
            return None
        j += 1
    return T.line_of(j)


def _find_else(T: _Text, node: ast.If, hdr_indent: str) -> int | None:
    for ln in range(node.body[-1].end_lineno + 1, node.orelse[0].lineno):
        text = T.lines[ln - 1]
        if _ELSE_RE.match(text) and T.indent(ln) == hdr_indent:
            return ln
    return None


def _flip_s1(T: _Text, s: Site):
    node: ast.If = s.node
    hdr = node.lineno
    ind = T.indent(hdr)
    colon = _colon_line(T, node)
    if colon is None or node.body[0].lineno <= colon:
        return None
    el = _find_else(T, node, ind)
    if el is None or node.orelse[0].lineno <= el:
        return None
    if T.indent(node.body[0].lineno) != T.indent(node.orelse[0].lineno):
        return None
    last = node.orelse[-1].end_lineno
    body_txt = "".join(T.lines[colon:el - 1])
    else_txt = T.lines[el - 1]
    orelse_txt = "".join(T.lines[el:last])
    ta, tb = T.span(node.test)
    h0 = T.line_start(hdr)
    header = T.src[h0:ta] + _negated_test_text(T, node.test, False) + T.src[tb : T.line_start(colon + 1)]
    return (h0, T.line_start(last + 1), header + orelse_txt + else_txt + body_txt)


def _flip_s3(T: _Text, s: Site, strlines: set[int]):
    node: ast.If = s.node
    ind = T.indent(node.lineno)
    if s.bit:  # else-form -> flat
        o = node.orelse
        if len(o) == 1 and isinstance(o[0], ast.If):
            p = T.off(o[0].lineno, o[0].col_offset)
            if T.src.startswith("elif", p):
                return _replace(T.src, p, p + 4, "if")
        el = _find_else(T, node, ind)
        if el is None or o[0].lineno <= el:
            return None
        last = o[-1].end_lineno
        if any(ln in strlines for ln in range(el + 1, last + 1)):
            return None
        oind = T.indent(o[0].lineno)
        if not oind.startswith(ind) or oind == ind:
            return None
        out = []
        for ln in range(el + 1, last + 1):
            text = T.lines[ln - 1]
            if text.startswith(oind):
                out.append(ind + text[len(oind):])
            elif not text.strip():
                out.append(text)
            elif text.lstrip().startswith("#"):
                out.append(ind + text.lstrip())
            else:
                return None
        return (T.line_start(el), T.line_start(last + 1), "".join(out))
    # flat -> else-form
    rest = s.block[s.index + 1 :]
    if len(rest) == 1 and isinstance(rest[0], ast.If) and not getattr(rest[0], "decorator_list", None):
        p = T.off(rest[0].lineno, rest[0].col_offset)
        if T.src.startswith("if", p) and T.indent(rest[0].lineno) == ind and T.lines[rest[0].lineno - 1].strip().startswith("if"):
            return _replace(T.src, p, p + 2, "elif")
    first = min([rest[0].lineno] + [d.lineno for d in getattr(rest[0], "decorator_list", [])])
    if T.indent(first) != ind or T.lines[first - 1][len(ind):].startswith(("else", "elif")):
        return None
    last = rest[-1].end_lineno
    if any(ln in strlines for ln in range(first, last + 1)):
        return None
    colon = _colon_line(T, node)
    unit = "    "
    if colon is not None and node.body[0].lineno > colon:
        bind = T.indent(node.body[0].lineno)
        if bind.startswith(ind) and bind != ind:
            unit = bind[len(ind):]
    out = [ind + "else:\n"]
    for ln in range(first, last + 1):
        text = T.lines[ln - 1]
        out.append(unit + text if text.strip() else text)
    return (T.line_start(first), T.line_start(last + 1), "".join(out))


def _flip(src: str, tree, s: Site):
    T = _Text(src)
    try:
        if s.kind == "S1":
            return _flip_s1(T, s)
        if s.kind == "S3":
            return _flip_s3(T, s, _string_lines(tree))
        return _flip_simple(T, s)
    except (IndexError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# public API
# --------------------------------------------------------------------------- #
def _site_row(s: Site) -> dict:
    return {"line": s.line, "kind": s.kind, "kind_name": KIND_NAMES[s.kind]}


def embed(code: str, key: str, time_budget: float | None = None) -> dict:
    """Return the marked source plus a per-site report. Raises SyntaxError.

    With time_budget (seconds), embedding stops early and returns what it has
    marked so far. Every accepted edit is already verified, so the partial
    result is still equivalent.
    """
    import time

    deadline = time.monotonic() + time_budget if time_budget else None
    src = normalize(code)
    kb = key.encode()
    tree = ast.parse(src)
    canon0 = canonical_dump(tree)
    first = collect_sites(tree, kb)
    before = {s.sid: s.bit for s in first}
    sids0 = set(before)
    skip: set[str] = set()

    def apply(src_, edits):
        for a, b, new in sorted(edits, key=lambda e: e[0], reverse=True):
            src_ = src_[:a] + new + src_[b:]
        return src_

    def check(new_src, wanted):
        """Parse, prove equivalence, and confirm every wanted site now holds its bit."""
        try:
            t2 = ast.parse(new_src)
            if canonical_dump(t2) != canon0:
                return None
            after = {x.sid: x for x in collect_sites(t2, kb)}
            if set(after) != sids0 or any(after[s.sid].bit != s.target for s in wanted):
                return None
            return t2
        except (SyntaxError, ValueError, KeyError, RecursionError):
            return None

    for _ in range(len(first) + 5):
        if deadline and time.monotonic() > deadline:
            break
        todo = [s for s in collect_sites(tree, kb) if s.bit != s.target and s.sid not in skip]
        if not todo:
            break
        # 1. compute one edit per site against the current text
        planned = []
        for s in todo:
            e = _flip(src, tree, s)
            if e is None:
                skip.add(s.sid)
            else:
                planned.append((e, s))
        # 2. greedily keep edits whose spans do not overlap (nested ones wait a round)
        planned.sort(key=lambda x: (x[0][0], -x[0][1]))
        batch, end = [], -1
        for e, s in planned:
            if e[0] >= end:
                batch.append((e, s))
                end = e[1]
        if not batch:
            continue
        new = apply(src, [e for e, _ in batch])
        t2 = check(new, [s for _, s in batch])
        if t2 is not None:
            src, tree = new, t2
            continue
        # 3. the batch failed verification: fall back to one edit at a time
        for e, s in batch:
            if deadline and time.monotonic() > deadline:
                break
            fresh = next((x for x in collect_sites(tree, kb) if x.sid == s.sid), None)
            e2 = _flip(src, tree, fresh) if fresh is not None and fresh.bit != fresh.target else None
            if e2 is None:
                skip.add(s.sid)
                continue
            new = apply(src, [e2])
            t2 = check(new, [fresh])
            if t2 is None:
                skip.add(s.sid)
            else:
                src, tree = new, t2
    final = collect_sites(tree, kb)
    equivalent = canonical_dump(tree) == canon0
    rows = []
    for s in final:
        r = _site_row(s)
        r.update(target=s.target, before=before.get(s.sid, s.bit), after=s.bit)
        r["flipped"] = r["before"] != r["after"]
        rows.append(r)
    return {
        "marked": src,
        "n_sites": len(final),
        "n_set": sum(1 for s in final if s.bit == s.target),
        "n_flipped": sum(1 for r in rows if r["flipped"]),
        "equivalent": equivalent,
        "commitment": hashlib.sha256(key.encode()).hexdigest(),
        "sites": rows,
    }


def _score(sites: list[Site]) -> dict:
    n = len(sites)
    k = sum(1 for s in sites if s.bit == s.target)
    p = binom_pvalue(k, n)
    return {"n": n, "k": k, "p": p, "verdict": verdict(p, n)}


def control_key(key: str) -> str:
    return "control:" + hashlib.sha256(key.encode()).hexdigest()[:16]


def detect(code: str, key: str, with_control: bool = True) -> dict:
    """Score how strongly `code` carries the fingerprint of `key`. Raises SyntaxError."""
    tree = ast.parse(normalize(code))
    sites = collect_sites(tree, key.encode())
    out = _score(sites)
    rows = []
    for s in sites:
        r = _site_row(s)
        r.update(bit=s.bit, target=s.target, match=s.bit == s.target)
        rows.append(r)
    out["sites"] = rows
    if with_control:
        out["control"] = wrong_key_control(sites, key, out["k"])
    return out


def wrong_key_control(sites: list[Site], key: str, real_k: int) -> dict:
    """Score the same sites under many wrong keys: the detector's measured null.

    One wrong key is a single coin-flip draw and can land high by luck. Many
    keys show what chance looks like for this exact code, and how often a wrong
    key would wrongly reach p < 0.05 (it should be about 5%).
    Keys are derived from the real key, so results are reproducible.
    """
    n = len(sites)
    n_keys = max(100, min(1000, 200_000 // max(n, 1)))
    base = hashlib.sha256(key.encode()).hexdigest()[:16]
    sids = [s.sid.encode() for s in sites]
    bits = [s.bit for s in sites]
    ks = []
    for i in range(n_keys):
        kb = f"control:{i}:{base}".encode()
        ks.append(sum(
            1 for sid, b in zip(sids, bits)
            if hmac.new(kb, sid, hashlib.sha256).digest()[0] & 1 == b
        ))
    ks.sort()
    med = ks[n_keys // 2]
    p_med = binom_pvalue(med, n)
    return {
        "n": n,
        "k": med,  # the median wrong key
        "p": p_med,
        "verdict": verdict(p_med, n),
        "keys": n_keys,
        "k_max": ks[-1],
        "frac_p05": sum(1 for k in ks if binom_pvalue(k, n) < 0.05) / n_keys,
        # share of wrong keys scoring at least as well as the real key
        "p_empirical": (sum(1 for k in ks if k >= real_k) + 1) / (n_keys + 1),
    }


def equivalent(original: str, marked: str) -> bool:
    """True if `marked` is `original` up to Nightshade's equivalence rewrites."""
    return canonical_dump(ast.parse(normalize(original))) == canonical_dump(ast.parse(normalize(marked)))
