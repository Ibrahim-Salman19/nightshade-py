"""Nightshade-Py core: keyed, semantics-preserving provenance watermarks for Python.

A *site* is a place where Python offers two spellings of the same program, for
example ``[]`` and ``list()``, or ``return`` and ``return None``. Each site
carries one bit. A secret key chooses the bit for every site through
HMAC-SHA256. The marked file behaves like the original. Anyone holding the key
can later count how many sites agree with it and get a binomial p-value.

All bits live in the AST, so formatters (black, ruff format, autopep8, isort),
comment stripping and identifier renaming cannot remove them.

This module finds sites and computes the canonical form used to prove that an
edit kept the program the same. It never executes or modifies code.

Site ids are a storage format: a mark can only be found again if the ids come
out the same years later, on another Python version. ``tests/test_format.py``
pins them.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
from collections.abc import Iterator, Sequence
from dataclasses import dataclass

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

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_NAMED_NODES = tuple(  # nodes that bind a name held in .name as a plain string
    getattr(ast, n)
    for n in ("MatchAs", "MatchStar", "TypeVar", "ParamSpec", "TypeVarTuple")
    if hasattr(ast, n)
)
_TYPE_ALIAS: tuple[type, ...] = (ast.TypeAlias,) if hasattr(ast, "TypeAlias") else ()

# Calls whose arguments static tools require to be written as literals.
_LITERAL_ARG_CALLS = frozenset(
    {"namedtuple", "NamedTuple", "TypedDict", "Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"}
)


# --------------------------------------------------------------------------- #
# predicates on tests and blocks
# --------------------------------------------------------------------------- #
def _is_not(test: ast.expr) -> bool:
    return isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)


def _is_neg(test: ast.expr) -> bool:
    """A test counts as negated if it is `not x`, `a not in b` or `a is not b`."""
    if _is_not(test):
        return True
    if isinstance(test, ast.Compare) and len(test.ops) == 1:
        return isinstance(test.ops[0], (ast.NotIn, ast.IsNot))
    return False


def _neg_ok(test: ast.expr) -> bool:
    """No double negation, so that toggling is an exact involution."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return not _is_neg(test.operand)
    return True


def _is_pass_or_ellipsis(st: ast.stmt) -> bool:
    return isinstance(st, ast.Pass) or (
        isinstance(st, ast.Expr)
        and isinstance(st.value, ast.Constant)
        and st.value.value is Ellipsis
    )


def _sole_pass(block: Sequence[ast.stmt]) -> bool:
    return len(block) == 1 and _is_pass_or_ellipsis(block[0])


def _is_none(e: ast.expr | None) -> bool:
    return isinstance(e, ast.Constant) and e.value is None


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


def _s3_ok(st: ast.If, block: Sequence[ast.stmt], i: int) -> bool:
    if not isinstance(st.body[-1], TERMINATORS):
        return False
    if st.orelse:  # else-form: must be last in its block
        if i != len(block) - 1:
            return False
        return len(st.orelse) <= S3_MAX_REST and not _sole_pass(st.orelse)
    # flat form: the following siblings would become the else block
    n_rest = len(block) - i - 1
    if not 0 < n_rest <= S3_MAX_REST:
        return False
    return not (n_rest == 1 and _is_pass_or_ellipsis(block[-1]))


def _s4_ok(n: ast.expr) -> bool:
    return isinstance(n, (ast.List, ast.Tuple)) and bool(n.elts) and isinstance(n.ctx, ast.Load)


def _ifexp_ok(n: ast.IfExp) -> bool:
    bad = (ast.IfExp, ast.Lambda, ast.NamedExpr)
    return _neg_ok(n.test) and not isinstance(n.body, bad) and not isinstance(n.orelse, bad)


def _is_block(value: object) -> bool:
    return isinstance(value, list) and bool(value) and isinstance(value[0], ast.stmt)


# --------------------------------------------------------------------------- #
# module facts
# --------------------------------------------------------------------------- #
_TYPING = ("typing", "typing_extensions", "mypy_extensions")


class Bindings:
    """What the whole module says about names: which are bound anywhere in it, and
    whether it is written for a type checker (it has annotations or imports the
    tools to write types)."""

    def __init__(self, tree: ast.AST):
        self.star = False  # a star import can bind anything
        self.typed = False
        self.bound: set[str] = set()
        bind = self.bound.add
        for n in ast.walk(tree):
            if isinstance(n, ast.Name):
                if isinstance(n.ctx, (ast.Store, ast.Del)):
                    bind(n.id)
            elif isinstance(n, ast.arg):
                bind(n.arg)
                self.typed |= n.annotation is not None
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                bind(n.name)
                self.typed |= n.returns is not None
            elif isinstance(n, ast.ClassDef):
                bind(n.name)
            elif isinstance(n, ast.AnnAssign):
                self.typed = True
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                self._import(n)
            elif isinstance(n, (ast.Global, ast.Nonlocal)):
                self.bound.update(n.names)
            elif isinstance(n, (ast.ExceptHandler, *_NAMED_NODES)):
                if name := getattr(n, "name", None):
                    bind(name)
            elif isinstance(n, ast.MatchMapping) and n.rest:
                bind(n.rest)

    def _import(self, n: ast.Import | ast.ImportFrom) -> None:
        modules = [n.module] if isinstance(n, ast.ImportFrom) else [a.name for a in n.names]
        self.typed |= any(m in _TYPING for m in modules)
        for a in n.names:
            if a.name == "*":
                self.star = True
            else:
                self.bound.add((a.asname or a.name).split(".")[0])

    def builtin_ok(self, name: str) -> bool:
        return not self.star and name not in self.bound


def _s8_kind(n: ast.AST, info: Bindings) -> tuple[str, int] | None:
    """('list' | 'dict', current bit) if n is an empty-container site, else None."""
    if isinstance(n, ast.List):
        if not n.elts and isinstance(n.ctx, ast.Load) and info.builtin_ok("list"):
            return "list", 0
    elif isinstance(n, ast.Dict):
        if not n.keys and info.builtin_ok("dict"):
            return "dict", 0
    elif (
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id in ("list", "dict")
        and not n.args
        and not n.keywords
        and info.builtin_ok(n.func.id)
    ):
        return n.func.id, 1
    return None


def _promises_value(fn: ast.AST) -> bool:
    """True for a function annotated to return something other than None."""
    returns = getattr(fn, "returns", None)
    return returns is not None and not _is_none(returns)


def _is_async_generator(fn: ast.AST) -> bool:
    """True if fn is `async def` with a yield of its own (not a nested function's)."""
    if not isinstance(fn, ast.AsyncFunctionDef):
        return False
    todo: list[ast.AST] = list(fn.body)
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            return True
        if not isinstance(n, (*_FUNCTIONS, ast.Lambda, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(n))
    return False


# --------------------------------------------------------------------------- #
# which names get their type in which branch
# --------------------------------------------------------------------------- #
_SCOPES = (*_FUNCTIONS, ast.Lambda, ast.ClassDef)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def first_param(fn: ast.AST) -> str:
    """The name a method gives to its own object, usually `self`."""
    if not isinstance(fn, _FUNCTIONS):
        return ""
    params = [*fn.args.posonlyargs, *fn.args.args]
    return params[0].arg if params else ""


def _is_empty_container(value: ast.expr | None) -> bool:
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
        return value.func.id in ("list", "dict", "set") and not (value.args or value.keywords)
    if isinstance(value, ast.List):
        return not value.elts
    return isinstance(value, ast.Dict) and not value.keys


def _constant_type(value: ast.expr | None) -> str:
    if isinstance(value, ast.JoinedStr):
        return "str"
    if isinstance(value, ast.Constant) and value.value is not None:
        return type(value.value).__name__
    return ""


class Names:
    """What some statements bind and use. ``obj`` is the name of the method's own
    object, whose attributes count as names with a dot in front."""

    def __init__(self, nodes: Sequence[ast.AST], obj: str, nested: bool = True):
        self.obj = obj
        self.bound: dict[str, set[str]] = {}  # name -> types of its constants, "" if unclear
        self.decided: set[str] = set()  # names that have a type from here on
        self.open: set[str] = set()  # empty containers: the first item gives the type
        self.used: set[str] = set()
        todo = list(nodes)
        while todo:
            n = todo.pop()
            self._visit(n)
            if isinstance(n, (*_SCOPES, *_COMPREHENSIONS)):
                self.used |= {self._name(m) for m in ast.walk(n)}
            elif isinstance(n, ast.AugAssign):  # no first assignment, so no type
                self.used.add(self._name(n.target))
                todo.append(n.value)
            else:
                children = ast.iter_child_nodes(n)
                todo.extend(c for c in children if nested or not isinstance(c, ast.stmt))

    def _name(self, n: ast.AST) -> str:
        if isinstance(n, ast.Name):
            return n.id
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
            return f".{n.attr}" if n.value.id == self.obj else ""
        return ""

    def _bind(self, name: str | None, constant: str = "", decided: bool = True) -> None:
        if name:
            self.bound.setdefault(name, set()).add(constant)
            if decided:
                self.decided.add(name)

    def _visit(self, n: ast.AST) -> None:
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            typed = isinstance(n, ast.AnnAssign)
            for t in targets:
                constant = "" if typed else _constant_type(n.value)
                empty = _is_empty_container(n.value)
                self._bind(self._name(t), constant, typed or not (empty or _is_none(n.value)))
                if empty and not typed:
                    self.open.add(self._name(t))
        elif isinstance(n, (*_FUNCTIONS, ast.ClassDef)):
            self._bind(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                self._bind((a.asname or a.name).split(".")[0])
        elif isinstance(n, (ast.ExceptHandler, *_NAMED_NODES)):
            self._bind(getattr(n, "name", None))
        elif isinstance(n, ast.MatchMapping):
            self._bind(n.rest)
        elif isinstance(n, (ast.Name, ast.Attribute)):
            name = self._name(n)
            if not isinstance(n.ctx, ast.Store):
                self.used.add(name)
            elif name not in self.bound:
                self._bind(name)  # a loop, `with` or tuple target


def attributes_of(body: Sequence[ast.stmt]) -> set[str]:
    """Attributes of a class that have a type wherever its methods stand: those the
    class body declares and those `__init__` sets."""
    out = {f".{name}" for name in Names(body, "", nested=False).decided}
    for st in body:
        if isinstance(st, _FUNCTIONS) and st.name == "__init__":
            out |= {n for n in Names(st.body, first_param(st)).bound if n.startswith(".")}
    return out


def _type_depends_on_order(body: Names, orelse: Names, known: set[str], opened: set[str]) -> bool:
    """Would a type checker see other types if the two branches changed places?

    mypy gives a name the type of its first assignment in the text, and wants its
    annotation there. So a name that is new here must not be assigned in one
    branch and appear in the other, unless both give it the same kind of constant.
    And if a name holds an empty container, the first item put into it decides, so
    it must not appear in both.
    """
    if (body.used & orelse.used & opened) - known:
        return True
    for one, other in ((body, orelse), (orelse, body)):
        for name in one.bound.keys() - known:
            if name in other.bound:
                kinds = one.bound[name] | other.bound[name]
                if len(kinds) > 1 or "" in kinds:
                    return True
            elif name in other.used:
                return True
    return False


# --------------------------------------------------------------------------- #
# canonical text of a tree
# --------------------------------------------------------------------------- #
class _Canon:
    """Render a tree as text with every site in its bit-0 spelling.

    With ``anonymize`` every identifier becomes ``_``: that is the "shape" used
    in site ids. The text follows Python 3.12's ``ast.dump(annotate_fields=False)``
    on purpose and is produced here rather than by ``ast.dump`` because that
    function's output changed in 3.13, which would change every id.

    """

    def __init__(self, info: Bindings, anonymize: bool = False):
        self.info = info
        self.anon = anonymize
        # Sites nest inside each other's tests, so their shapes share work. The
        # collector clears this after each outermost test to bound its size.
        self.cache: dict[int, str] = {}

    _REUSED = (ast.IfExp, ast.Compare, ast.UnaryOp, ast.List, ast.Tuple)

    # generic rendering ----------------------------------------------------
    def _value(self, v: object) -> str:
        if isinstance(v, ast.AST):
            return self.node(v)
        if isinstance(v, list):
            if _is_block(v):
                return f"[{', '.join(self.block(v))}]"
            return f"[{', '.join([self._value(x) for x in v])}]"
        try:
            return repr(v)
        except ValueError:  # an int literal beyond Python's decimal digit limit
            return hex(v) if isinstance(v, int) else f"<{type(v).__name__}>"

    def _fields(self, n: ast.AST, **override: str) -> str:
        cls = type(n)
        parts: list[str] = []
        named = False
        for name in n._fields:
            text = override.get(name)
            if text is None:
                v = getattr(n, name, None)
                if v is None and getattr(cls, name, ...) is None:
                    named = True  # an omitted optional field: the rest are named
                    continue
                text = self._value(v)
            parts.append(f"{name}={text}" if named else text)
        return f"{cls.__name__}({', '.join(parts)})"

    def node(self, n: ast.AST) -> str:
        if not (self.anon and isinstance(n, self._REUSED)):
            return self._render(n)
        cached = self.cache.get(id(n))
        if cached is None:
            cached = self.cache[id(n)] = self._render(n)
        return cached

    # expressions ----------------------------------------------------------
    def _render(self, n: ast.AST) -> str:
        if isinstance(n, ast.Name):
            name = "_" if self.anon else n.id
            return f"Name({name!r}, {type(n.ctx).__name__}())"
        if isinstance(n, ast.Constant):
            return f"Constant({self._value(n.value)})"  # u"" is "": formatters drop the prefix
        if isinstance(n, ast.arg) and self.anon:
            return self._fields(n, arg="'_'")
        if isinstance(n, ast.IfExp) and _ifexp_ok(n) and _is_neg(n.test):
            return f"IfExp({self.positive(n.test)}, {self.node(n.orelse)}, {self.node(n.body)})"
        if isinstance(n, ast.Compare) and _is_membership(n):
            return self._fields(n, comparators=f"[{self._as_list(n.comparators[0])}]")
        if isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
            return self._fields(n, iter=self._as_list(n.iter))
        if isinstance(n, ast.Return) and _is_none(n.value):
            return "Return()"
        if isinstance(n, ast.Call) and not self.anon:
            # Shapes skip this rewrite, so an empty container inside a test is
            # part of its shape and is never flipped (see SiteCollector).
            kind = _s8_kind(n, self.info)
            if kind:
                return "List([], Load())" if kind[0] == "list" else "Dict([], [])"
        return self._fields(n)

    def _as_list(self, e: ast.expr) -> str:
        """An iterable or `in` operand, with a tuple literal shown as a list."""
        if isinstance(e, ast.Tuple) and _s4_ok(e):
            return f"List({self._value(e.elts)}, Load())"
        return self.node(e)

    def positive(self, test: ast.expr) -> str:
        """The test with its negation removed."""
        if isinstance(test, ast.UnaryOp) and _is_not(test):
            return self.node(test.operand)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            left, right = self.node(test.left), test.comparators[0]
            if isinstance(test.ops[0], ast.NotIn):
                return f"Compare({left}, [In()], [{self._as_list(right)}])"
            if isinstance(test.ops[0], ast.IsNot):
                return f"Compare({left}, [Is()], [{self.node(right)}])"
        return self.node(test)

    # statements -----------------------------------------------------------
    def block(self, stmts: Sequence[ast.stmt]) -> list[str]:
        if _sole_pass(stmts):
            return ["Pass()"]
        out: list[str] = []
        pending = list(stmts)
        i = 0
        while i < len(pending):
            st = pending[i]
            if isinstance(st, ast.If):
                if _s1_ok(st) and _is_neg(st.test):
                    body, orelse = self.block(st.orelse), self.block(st.body)
                    out.append(
                        f"If({self.positive(st.test)}, [{', '.join(body)}], [{', '.join(orelse)}])"
                    )
                elif st.orelse and _s3_ok(st, pending, i):
                    pending.extend(st.orelse)
                    out.append(self._fields(st, orelse="[]"))
                else:
                    out.append(self._fields(st))
            else:
                out.append(self.node(st))
            i += 1
        return out


def _is_membership(n: ast.Compare) -> bool:
    return len(n.ops) == 1 and isinstance(n.ops[0], (ast.In, ast.NotIn))


def canonical_dump(tree: ast.AST, info: Bindings | None = None) -> str:
    """The program with every site set to bit 0, as text.

    Two sources with the same canonical text differ only in Nightshade's
    behaviour-preserving spellings. ``info`` is only needed for a fragment,
    whose own text does not show what the rest of the module binds.
    """
    return _Canon(info or Bindings(tree)).node(tree)


# --------------------------------------------------------------------------- #
# site discovery, walked in canonical order so that flips never reorder sites
# --------------------------------------------------------------------------- #
@dataclass
class Site:
    kind: str
    node: ast.AST
    bit: int
    shape: str
    block: Sequence[ast.stmt] | None = None
    index: int = -1
    inert: str = ""  # why this site is never rewritten; inert sites are not scored
    sid: str = ""
    target: int = -1

    @property
    def line(self) -> int:
        return getattr(self.node, "lineno", 0)

    @property
    def base(self) -> str:
        """The site id without its number."""
        return f"{self.kind}|{self.shape}"


class SiteCollector:
    """Walk a module and list its sites.

    Some sites are *inert*: rewriting them would break the program, upset type
    checkers, or change the id of another site. They still take part in
    numbering, so ids do not depend on which sites are inert, but they are
    neither rewritten nor scored. Inertness depends only on the program, never
    on the key or on the current spelling, so it does not bias the statistics.
    """

    def __init__(self, tree: ast.AST, info: Bindings | None = None):
        self.tree = tree
        self.info = info or Bindings(tree)
        self.shapes = _Canon(self.info, anonymize=True)
        self.sites: list[Site] = []
        # Every function when it is entered and left, and the number of sites by then.
        self.functions: list[tuple[ast.AST, int, bool]] = []
        self._typing = 0  # inside an annotation, subscript or literal-only call
        self._frozen = 0  # inside an expression whose shape is part of a site id
        self._return_inert = ""  # why `return` / `return None` is fixed in this function
        # For type checkers: which names have a type by now, and which attributes of
        # the class (written ".name") do wherever its methods stand?
        self._checked = self.info.typed
        self._known: set[str] = set()
        self._open: set[str] = set()  # empty containers whose type comes later
        self._attributes: set[str] = set()
        self._obj = ""

    def run(self) -> list[Site]:
        self.visit_block(getattr(self.tree, "body", []), self.tree)
        return self.sites

    def _enter_shape(self, really: bool = True) -> None:
        self._frozen += really

    def _leave_shape(self, really: bool = True) -> None:
        self._frozen -= really
        if not self._frozen:
            self.shapes.cache.clear()

    def _hash(self, text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:12]

    # blocks ---------------------------------------------------------------
    def visit_block(self, block: Sequence[ast.stmt], parent: ast.AST) -> None:
        if _sole_pass(block):
            st = block[0]
            inert = "stub body of a typed function" if _promises_value(parent) else ""
            self.sites.append(
                Site("S6", st, int(isinstance(st, ast.Expr)), type(parent).__name__, inert=inert)
            )
        for i, st in enumerate(block):
            if self._checked:
                names = Names([st], self._obj, nested=False)
                self._known |= names.decided
                self._open |= names.open
            self.visit_stmt(st, block, i)

    def visit_stmt(self, st: ast.stmt, block: Sequence[ast.stmt], i: int) -> None:
        if isinstance(st, ast.If):
            self._visit_if(st, block, i)
            return
        if isinstance(st, ast.Return) and (st.value is None or _is_none(st.value)):
            bit = int(st.value is not None)
            self.sites.append(Site("S7", st, bit, "ret", inert=self._return_inert))
            return
        if isinstance(st, (ast.For, ast.AsyncFor)) and _s4_ok(st.iter):
            self._s4(st.iter, "for")
        if isinstance(st, _FUNCTIONS):
            outer = self._return_inert
            if _is_async_generator(st):
                self._return_inert = "a value is not allowed in an async generator"
            elif _promises_value(st):
                self._return_inert = "type checkers want an explicit None here"
            else:
                self._return_inert = ""
            self.functions.append((st, len(self.sites), True))
            scope = self._known, self._open, self._attributes, self._obj
            self._open, self._obj = set(), first_param(st)
            self._known = set() if st.name == "__init__" else set(self._attributes)
            self._attributes = set()
            self.visit_children(st)
            self._known, self._open, self._attributes, self._obj = scope
            self.functions.append((st, len(self.sites), False))
            self._return_inert = outer
            return
        if isinstance(st, ast.ClassDef) and self._checked:
            scope = self._known, self._open, self._attributes, self._obj
            self._known, self._open, self._obj = set(), set(), ""
            self._attributes = attributes_of(st.body)
            self.visit_children(st)
            self._known, self._open, self._attributes, self._obj = scope
            return
        if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and _assigns_dunder(st):
            self._typing += 1  # static tools read __all__, __slots__, ... as literals
            self.visit_children(st)
            self._typing -= 1
            return
        self.visit_children(st)

    def _visit_if(self, st: ast.If, block: Sequence[ast.stmt], i: int) -> None:
        s1, s3 = _s1_ok(st), _s3_ok(st, block, i)
        neg = _is_neg(st.test)
        if s1:
            inert = ""
            if self._checked:
                body, orelse = Names(st.body, self._obj), Names(st.orelse, self._obj)
                if _type_depends_on_order(body, orelse, self._known, self._open):
                    inert = "a name gets its type in one of the branches"
            shape = self._hash(self.shapes.positive(st.test))
            self.sites.append(Site("S1", st, int(neg), shape, inert=inert))
        if s3:
            shape = self._hash(self.shapes.node(st.test)) + type(st.body[-1]).__name__
            self.sites.append(Site("S3", st, int(bool(st.orelse)), shape, block, i))
        self._enter_shape(s1 or s3)
        self.visit_expr(st.test, st)
        self._leave_shape(s1 or s3)
        before, after = self._known, set(self._known)
        for b in [st.orelse, st.body] if (s1 and neg) else [st.body, st.orelse]:
            if b:
                if s1:  # neither branch comes first: the key decides
                    self._known = set(before)
                self.visit_block(b, st)
                after |= self._known
        self._known = after

    def visit_children(self, node: ast.AST) -> None:
        for name, value in ast.iter_fields(node):
            typing = name in ("annotation", "returns", "type_params") or isinstance(
                node, _TYPE_ALIAS
            )
            self._typing += typing
            if _is_block(value):
                self.visit_block(value, node)
            elif isinstance(value, list):
                for v in value:
                    if isinstance(v, ast.AST):
                        self.visit_any(v, node)
            elif isinstance(value, ast.AST):
                self.visit_any(value, node)
            self._typing -= typing

    def visit_any(self, v: ast.AST, parent: ast.AST) -> None:
        if isinstance(v, ast.expr):
            self.visit_expr(v, parent)
            return
        if isinstance(v, ast.comprehension) and _s4_ok(v.iter):
            self._s4(v.iter, "comp")
        self.visit_children(v)  # excepthandler, match_case, withitem, arguments, keyword, ...

    # expressions ----------------------------------------------------------
    def _s4(self, n: ast.expr, ctx: str) -> None:
        assert isinstance(n, (ast.List, ast.Tuple))
        inert = "inside a type expression" if self._typing else ""
        if any(_s8_kind(e, self.info) for e in n.elts):
            inert = inert or "holds an empty container"  # whose id names this node's type
        text = f"Tuple({self.shapes._value(n.elts)}, Load())"
        self.sites.append(
            Site("S4", n, int(isinstance(n, ast.Tuple)), ctx + self._hash(text), inert=inert)
        )

    def visit_expr(self, e: ast.expr, parent: ast.AST) -> None:
        s8 = _s8_kind(e, self.info)
        if s8:
            inert = ""
            if self._typing:
                inert = "static tools need a literal here"
            elif self._frozen:
                inert = "part of another site's shape"
            self.sites.append(Site("S8", e, s8[1], s8[0] + type(parent).__name__, inert=inert))
            if s8[1] == 1:
                return
        if isinstance(e, ast.Compare) and _is_membership(e) and _s4_ok(e.comparators[0]):
            self._s4(e.comparators[0], "in")
        if isinstance(e, ast.IfExp) and _ifexp_ok(e):
            neg = _is_neg(e.test)
            inert = "inside a type expression" if self._typing else ""
            shape = self._hash(self.shapes.positive(e.test))
            self.sites.append(Site("S2", e, int(neg), shape, inert=inert))
            self._enter_shape()
            self.visit_expr(e.test, e)
            self._leave_shape()
            for b in [e.orelse, e.body] if neg else [e.body, e.orelse]:
                self.visit_expr(b, e)
            return
        literal_args = isinstance(e, ast.Call) and _callee(e) in _LITERAL_ARG_CALLS
        s4_literal = self._is_s4_literal(e, parent)
        for child in ast.iter_child_nodes(e):
            typing = literal_args or (isinstance(e, ast.Subscript) and child is e.slice)
            self._typing += typing
            self._enter_shape(s4_literal)
            self.visit_any(child, e)
            self._leave_shape(s4_literal)
            self._typing -= typing

    @staticmethod
    def _is_s4_literal(e: ast.expr, parent: ast.AST) -> bool:
        if not _s4_ok(e):
            return False
        if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
            return e is parent.iter
        if isinstance(parent, ast.Compare):
            return _is_membership(parent) and e is parent.comparators[0]
        return False


def _callee(e: ast.Call) -> str:
    if isinstance(e.func, ast.Name):
        return e.func.id
    return e.func.attr if isinstance(e.func, ast.Attribute) else ""


def _assigns_dunder(st: ast.Assign | ast.AnnAssign | ast.AugAssign) -> bool:
    targets = st.targets if isinstance(st, ast.Assign) else [st.target]
    return any(
        isinstance(t, ast.Name) and t.id.startswith("__") and t.id.endswith("__") for t in targets
    )


def key_bit(key: bytes, sid: str) -> int:
    """The bit the key assigns to a site id."""
    return hmac.digest(key, sid.encode(), "sha256")[0] & 1


def collect_sites(
    tree: ast.AST, key: bytes | None = None, info: Bindings | None = None
) -> list[Site]:
    """All sites of a module, inert ones included, with ids and key bits set."""
    sites = SiteCollector(tree, info).run()
    seen: dict[str, int] = {}
    for s in sites:
        occ = seen.get(s.base, 0)
        seen[s.base] = occ + 1
        s.sid = f"{s.base}|{occ}"
        if key is not None:
            s.target = key_bit(key, s.sid)
    return sites


def active(sites: Sequence[Site]) -> Iterator[Site]:
    """The sites that can carry a bit."""
    return (s for s in sites if not s.inert)
