"""Nightshade-Py core: keyed, semantics-preserving provenance watermarks for Python.

A *site* is a place where Python offers two spellings that compile to the same
program, for example ``[]`` and ``list()``, or ``return`` and ``return None``.
Each site carries one bit. A secret key chooses the bit for every site through
HMAC-SHA256. The marked file runs exactly like the original. Anyone holding the
key can later count how many sites agree with it and get a binomial p-value.

All bits live in the AST, so formatters (black, ruff format, autopep8, isort),
comment stripping and identifier renaming cannot remove them.

Every site kind is chosen to be exactly equivalent in CPython. After each edit
the AST is checked against the original's canonical form.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import hmac
import math
from dataclasses import dataclass, field

TERMINATORS = (ast.Return, ast.Raise, ast.Continue, ast.Break)
S3_MAX_REST = 3  # keep the early-return rewrite short so the code stays natural

KIND_NAMES = {
    "S1": "if/else branch order",
    "S2": "ternary branch order",
    "S3": "else after early exit",
    "S4": "list vs tuple literal",
    "S6": "pass vs ...",
    "S7": "return vs return None",
    "S8": "[] / {} vs list() / dict()",
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _is_neg(test: ast.expr) -> bool:
    """A test counts as negated if it is `not x`, `a not in b` or `a is not b`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return True
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        return isinstance(test.ops[0], (ast.NotIn, ast.IsNot))
    return False


def _neg_ok(test: ast.expr) -> bool:
    """No double negation, so that toggling is an exact involution."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return not _is_neg(test.operand)
    return True


def _strip_neg(test: ast.expr) -> ast.expr:
    """Return the test with its negation removed (AST level, on a copy)."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return copy.deepcopy(test.operand)
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        t = copy.deepcopy(test)
        if isinstance(t.ops[0], ast.NotIn):
            t.ops = [ast.In()]
        elif isinstance(t.ops[0], ast.IsNot):
            t.ops = [ast.Is()]
        return t
    return copy.deepcopy(test)


def _is_pass_or_ellipsis(st: ast.stmt) -> bool:
    return isinstance(st, ast.Pass) or (
        isinstance(st, ast.Expr)
        and isinstance(st.value, ast.Constant)
        and st.value.value is Ellipsis
    )


def _sole_pass(block) -> bool:
    return len(block) == 1 and _is_pass_or_ellipsis(block[0])


def bound_names(tree: ast.AST):
    """Every name bound anywhere in the module, plus a star-import flag."""
    names, star = set(), False
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            names.add(n.id)
        elif isinstance(n, ast.arg):
            names.add(n.arg)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                if a.name == "*":
                    star = True
                else:
                    names.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            names.update(n.names)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            names.add(n.name)
        elif hasattr(ast, "MatchAs") and isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            names.add(n.name)
        elif hasattr(ast, "MatchMapping") and isinstance(n, ast.MatchMapping) and n.rest:
            names.add(n.rest)
    return names, star


class _Info:
    def __init__(self, tree):
        self.bound, self.star = bound_names(tree)

    def builtin_ok(self, name: str) -> bool:
        return not self.star and name not in self.bound


# --------------------------------------------------------------------------- #
# expression-level canonicaliser (used for shapes and for the equivalence proof)
# --------------------------------------------------------------------------- #
def _ifexp_ok(n: ast.IfExp) -> bool:
    bad = (ast.IfExp, ast.Lambda, ast.NamedExpr)
    return _neg_ok(n.test) and not isinstance(n.body, bad) and not isinstance(n.orelse, bad)


def _s8_kind(n: ast.AST, info: _Info):
    """'list'/'dict' if n is an S8 site, with its current bit, else None."""
    if isinstance(n, ast.List) and not n.elts and isinstance(n.ctx, ast.Load) and info.builtin_ok("list"):
        return "list", 0
    if isinstance(n, ast.Dict) and not n.keys and info.builtin_ok("dict"):
        return "dict", 0
    if (
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id in ("list", "dict")
        and not n.args
        and not n.keywords
        and info.builtin_ok(n.func.id)
    ):
        return n.func.id, 1
    return None


def _s4_ok(n) -> bool:
    return isinstance(n, (ast.List, ast.Tuple)) and n.elts and isinstance(n.ctx, ast.Load)


class _ExprCanon(ast.NodeTransformer):
    """Rewrite every expression-level site into its bit-0 spelling."""

    def __init__(self, info: _Info, anonymize: bool = False):
        self.info, self.anon = info, anonymize

    def visit_IfExp(self, n):
        self.generic_visit(n)
        if _ifexp_ok(n) and _is_neg(n.test):
            return ast.IfExp(test=_strip_neg(n.test), body=n.orelse, orelse=n.body)
        return n

    def visit_Call(self, n):
        self.generic_visit(n)
        k = _s8_kind(n, self.info)
        if k and k[1] == 1:
            return ast.List(elts=[], ctx=ast.Load()) if k[0] == "list" else ast.Dict(keys=[], values=[])
        return n

    def _tuple_to_list(self, n):
        if _s4_ok(n) and isinstance(n, ast.Tuple):
            return ast.List(elts=n.elts, ctx=ast.Load())
        return n

    def visit_For(self, n):
        self.generic_visit(n)
        n.iter = self._tuple_to_list(n.iter)
        return n

    visit_AsyncFor = visit_For

    def visit_comprehension(self, n):
        self.generic_visit(n)
        n.iter = self._tuple_to_list(n.iter)
        return n

    def visit_Compare(self, n):
        self.generic_visit(n)
        if len(n.ops) == 1 and isinstance(n.ops[0], (ast.In, ast.NotIn)):
            n.comparators = [self._tuple_to_list(n.comparators[0])]
        return n

    def visit_Name(self, n):
        if self.anon:
            return ast.Name(id="_", ctx=n.ctx)
        return n

    def visit_arg(self, n):
        self.generic_visit(n)
        if self.anon:
            n.arg = "_"
        return n


def _shape(node: ast.AST, info: _Info) -> str:
    """Rename-proof, flip-proof fingerprint of an expression."""
    c = _ExprCanon(info, anonymize=True).visit(copy.deepcopy(node))
    d = ast.dump(c, annotate_fields=False, include_attributes=False)
    return hashlib.sha256(d.encode()).hexdigest()[:12]


# --------------------------------------------------------------------------- #
# site discovery, walked in canonical order so that flips never reorder sites
# --------------------------------------------------------------------------- #
@dataclass
class Site:
    kind: str
    node: ast.AST
    bit: int
    shape: str
    block: list | None = None
    index: int = -1
    sid: str = ""
    target: int = -1
    extra: dict = field(default_factory=dict)

    @property
    def line(self) -> int:
        return getattr(self.node, "lineno", 0)


def _s1_ok(st: ast.If) -> bool:
    b, o = st.body, st.orelse
    if not o:
        return False
    if len(o) == 1 and isinstance(o[0], ast.If):
        return False
    if len(b) == 1 and isinstance(b[0], ast.If):
        return False
    if isinstance(b[-1], TERMINATORS) or isinstance(o[-1], TERMINATORS):
        return False
    return _neg_ok(st.test)


def _s3_ok(st: ast.If, block, i) -> bool:
    if not isinstance(st.body[-1], TERMINATORS):
        return False
    if st.orelse:  # else-form: must be last in its block
        rest = st.orelse
        if i != len(block) - 1:
            return False
    else:  # flat form: the following siblings would become the else block
        rest = block[i + 1 :]
        if not rest:
            return False
    return len(rest) <= S3_MAX_REST and not _sole_pass(rest)


class SiteCollector:
    def __init__(self, tree: ast.AST):
        self.tree = tree
        self.info = _Info(tree)
        self.sites: list[Site] = []

    def run(self) -> list[Site]:
        self.visit_block(self.tree.body, self.tree)
        return self.sites

    # blocks ---------------------------------------------------------------
    def visit_block(self, block, parent):
        if _sole_pass(block):
            st = block[0]
            self.sites.append(
                Site("S6", st, int(isinstance(st, ast.Expr)), type(parent).__name__)
            )
        for i, st in enumerate(block):
            self.visit_stmt(st, block, i)

    def visit_stmt(self, st, block, i):
        if isinstance(st, ast.If):
            s1, s3 = _s1_ok(st), _s3_ok(st, block, i)
            if s1:
                self.sites.append(
                    Site("S1", st, int(_is_neg(st.test)), _shape(_strip_neg(st.test), self.info))
                )
            if s3:
                self.sites.append(
                    Site(
                        "S3",
                        st,
                        int(bool(st.orelse)),
                        _shape(st.test, self.info) + type(st.body[-1]).__name__,
                        block,
                        i,
                    )
                )
            self.visit_expr(st.test, st)
            parts = [st.orelse, st.body] if (s1 and _is_neg(st.test)) else [st.body, st.orelse]
            for b in parts:
                if b:
                    self.visit_block(b, st)
            return
        if isinstance(st, ast.Return):
            if st.value is None or (
                isinstance(st.value, ast.Constant) and st.value.value is None
            ):
                self.sites.append(Site("S7", st, int(st.value is not None), "ret"))
                return
        if isinstance(st, (ast.For, ast.AsyncFor)) and _s4_ok(st.iter):
            self._s4(st.iter, "for")
        self.visit_children(st)

    def visit_children(self, node):
        for _, value in ast.iter_fields(node):
            if isinstance(value, list):
                if value and isinstance(value[0], ast.stmt):
                    self.visit_block(value, node)
                else:
                    for v in value:
                        if isinstance(v, ast.AST):
                            self.visit_any(v, node)
            elif isinstance(value, ast.AST):
                self.visit_any(value, node)

    def visit_any(self, v, parent):
        if isinstance(v, ast.expr):
            self.visit_expr(v, parent)
        elif isinstance(v, ast.comprehension):
            if _s4_ok(v.iter):
                self._s4(v.iter, "comp")
            self.visit_children(v)
        else:  # excepthandler, match_case, withitem, arguments, keyword, ...
            self.visit_children(v)

    # expressions ----------------------------------------------------------
    def _s4(self, n, ctx):
        self.sites.append(
            Site("S4", n, int(isinstance(n, ast.Tuple)), ctx + _shape(ast.Tuple(elts=n.elts, ctx=ast.Load()), self.info))
        )

    def visit_expr(self, e, parent):
        k = _s8_kind(e, self.info)
        if k:
            self.sites.append(Site("S8", e, k[1], k[0] + type(parent).__name__))
            if k[1] == 1:
                return
        if isinstance(e, ast.Compare) and len(e.ops) == 1 and isinstance(e.ops[0], (ast.In, ast.NotIn)):
            if _s4_ok(e.comparators[0]):
                self._s4(e.comparators[0], "in")
        if isinstance(e, ast.IfExp) and _ifexp_ok(e):
            neg = _is_neg(e.test)
            self.sites.append(Site("S2", e, int(neg), _shape(_strip_neg(e.test), self.info)))
            self.visit_expr(e.test, e)
            for b in ([e.orelse, e.body] if neg else [e.body, e.orelse]):
                self.visit_expr(b, e)
            return
        for child in ast.iter_child_nodes(e):
            self.visit_any(child, e)


def collect_sites(tree: ast.AST, key: bytes | None = None) -> list[Site]:
    sites = SiteCollector(tree).run()
    seen: dict[str, int] = {}
    for s in sites:
        base = f"{s.kind}|{s.shape}"
        occ = seen.get(base, 0)
        seen[base] = occ + 1
        s.sid = f"{base}|{occ}"
        if key is not None:
            s.target = hmac.new(key, s.sid.encode(), hashlib.sha256).digest()[0] & 1
    return sites


# --------------------------------------------------------------------------- #
# canonical form: the program with every site set to bit 0
# --------------------------------------------------------------------------- #
def canonical_dump(tree: ast.AST) -> str:
    info = _Info(tree)
    t = copy.deepcopy(tree)

    def canon_block(block):
        if _sole_pass(block):
            block[0] = ast.Pass()
        i = 0
        while i < len(block):
            st = block[i]
            if isinstance(st, ast.If):
                if _s1_ok(st) and _is_neg(st.test):
                    st.test, st.body, st.orelse = _strip_neg(st.test), st.orelse, st.body
                if _s3_ok(st, block, i) and st.orelse:
                    block.extend(st.orelse)
                    st.orelse = []
            elif isinstance(st, ast.Return) and isinstance(st.value, ast.Constant) and st.value.value is None:
                st.value = None
            for _, value in ast.iter_fields(st):
                if isinstance(value, list) and value and isinstance(value[0], ast.stmt):
                    canon_block(value)
                elif isinstance(value, list):
                    for v in value:
                        if isinstance(v, (ast.excepthandler,)) or type(v).__name__ == "match_case":
                            canon_block(v.body)
            i += 1

    canon_block(t.body)
    t = _ExprCanon(info).visit(t)
    return ast.dump(t, annotate_fields=False, include_attributes=False)


# --------------------------------------------------------------------------- #
# statistics
# --------------------------------------------------------------------------- #
def binom_pvalue(k: int, n: int) -> float:
    """P(X >= k) for X ~ Binomial(n, 1/2)."""
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, j) for j in range(k, n + 1))
    return tail / (2 ** n)


def verdict(p: float, n: int) -> str:
    if n < 8:
        return "too few sites to decide"
    if p < 1e-6:
        return "watermark present (very strong evidence)"
    if p < 1e-3:
        return "watermark present (strong evidence)"
    if p < 0.05:
        return "weak evidence, inconclusive"
    return "no evidence of this watermark"
