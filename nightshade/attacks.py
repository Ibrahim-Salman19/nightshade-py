"""Simulated laundering attacks: what someone might do to hide where code came from.

Each attack takes Python source and returns Python source. They only rewrite
the syntax tree; nothing here ever runs the code.

* ``reformat``: parse and unparse, which drops comments and all formatting,
  like a very aggressive formatter.
* ``strip``: remove docstrings, then unparse.
* ``rename``: consistently rename user-defined identifiers to v1, v2, ...
* ``sort``: put neighbouring functions in alphabetical order.
"""

from __future__ import annotations

import ast
import builtins

from .order import reorder
from .text import Text, read

__all__ = ["ATTACKS", "reformat", "rename", "sort_functions", "strip"]

_BUILTINS = frozenset(dir(builtins)) | {"self", "cls", "__class__"}
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_FuncDef = ast.FunctionDef | ast.AsyncFunctionDef


# --------------------------------------------------------------------------- #
# reformat / strip
# --------------------------------------------------------------------------- #
def reformat(code: str) -> str:
    """Parse and unparse: comments, blank lines and formatting are lost."""
    return ast.unparse(ast.parse(code))


def _is_docstring(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def strip(code: str) -> str:
    """Remove module, class and function docstrings, then unparse."""
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, *_FUNCS)):
            body = node.body
            if body and _is_docstring(body[0]):
                body.pop(0)
                if not body and not isinstance(node, ast.Module):
                    body.append(ast.Pass())
    return ast.unparse(tree)


# --------------------------------------------------------------------------- #
# rename
# --------------------------------------------------------------------------- #
def _arg_names(args: ast.arguments) -> list[str]:
    out = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
    if args.vararg:
        out.append(args.vararg.arg)
    if args.kwarg:
        out.append(args.kwarg.arg)
    return out


class _Collector(ast.NodeVisitor):
    """Pass 1: find names the file defines, and names that must stay as they are."""

    def __init__(self) -> None:
        self.defined: list[str] = []  # in order of first appearance
        self.keep: set[str] = set()  # imported, class attributes, method names
        self.used: set[str] = set()  # every identifier-like string in the file
        self.func_params: dict[str, set[str]] = {}  # callable by plain name
        self.method_params: dict[str, set[str]] = {}  # callable as obj.name(...)
        self._scope: list[ast.AST] = []

    def _define(self, name: str | None) -> None:
        if name:
            self.used.add(name)
            self.defined.append(name)

    def _in_class(self) -> bool:
        return bool(self._scope) and isinstance(self._scope[-1], ast.ClassDef)

    def _scoped(self, node: ast.AST) -> None:
        self._scope.append(node)
        self.generic_visit(node)
        self._scope.pop()

    def visit_FunctionDef(self, node: _FuncDef) -> None:
        params = set(_arg_names(node.args))
        if self._in_class():
            self.keep.add(node.name)  # reached as an attribute: self.method()
            self.method_params.setdefault(node.name, set()).update(params)
            if node.name == "__init__":
                owner = self._scope[-1]
                assert isinstance(owner, ast.ClassDef)
                self.func_params.setdefault(owner.name, set()).update(params)
        else:
            self._define(node.name)
            self.func_params.setdefault(node.name, set()).update(params)
        self.used.add(node.name)
        self._scoped(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if self._in_class():
            self.keep.add(node.name)
        else:
            self._define(node.name)
        self.used.add(node.name)
        self._scoped(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._scoped(node)

    def visit_arg(self, node: ast.arg) -> None:
        self._define(node.arg)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        self.used.add(node.id)
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            if self._in_class():
                self.keep.add(node.id)  # class attribute
            else:
                self._define(node.id)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self._define(node.name)
        self.generic_visit(node)

    def _imported(self, node: ast.Import | ast.ImportFrom) -> None:
        for alias in node.names:
            bound = alias.asname or alias.name.split(".")[0]
            self.keep.add(bound)
            self.used.add(bound)

    visit_Import = _imported
    visit_ImportFrom = _imported

    def visit_Global(self, node: ast.Global | ast.Nonlocal) -> None:
        self.used.update(node.names)

    visit_Nonlocal = visit_Global

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.used.add(node.attr)
        self.generic_visit(node)

    def visit_keyword(self, node: ast.keyword) -> None:
        if node.arg:
            self.used.add(node.arg)
        self.generic_visit(node)

    # match statements (3.10+) bind names as raw strings
    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        self._define(node.name)
        self.generic_visit(node)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        self._define(node.name)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        self._define(node.rest)
        self.generic_visit(node)

    def visit_MatchClass(self, node: ast.MatchClass) -> None:
        self.used.update(node.kwd_attrs)
        self.generic_visit(node)


def _skip(name: str) -> bool:
    return name in _BUILTINS or name.startswith("__")


class _Renamer(ast.NodeTransformer):
    """Pass 2: apply one flat old->new map everywhere a defined name appears."""

    def __init__(self, mapping: dict[str, str], col: _Collector) -> None:
        self.m = mapping
        self.col = col

    def _r(self, name: str) -> str:
        return self.m.get(name, name)

    def _opt(self, name: str | None) -> str | None:
        return self._r(name) if name else name

    def visit_Call(self, node: ast.Call) -> ast.AST:
        # keyword arguments to functions defined in this file follow their params
        params = None
        if isinstance(node.func, ast.Name):
            params = self.col.func_params.get(node.func.id)
        elif isinstance(node.func, ast.Attribute):
            params = self.col.method_params.get(node.func.attr)
        if params:
            for kw in node.keywords:
                if kw.arg and kw.arg in params:
                    kw.arg = self._r(kw.arg)
        self.generic_visit(node)
        return node

    def visit_Name(self, node: ast.Name) -> ast.AST:
        node.id = self._r(node.id)
        return node

    def visit_arg(self, node: ast.arg) -> ast.AST:
        node.arg = self._r(node.arg)
        self.generic_visit(node)
        return node

    def visit_FunctionDef(self, node: _FuncDef | ast.ClassDef) -> ast.AST:
        node.name = self._r(node.name)
        self.generic_visit(node)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.AST:
        node.name = self._opt(node.name)
        self.generic_visit(node)
        return node

    def visit_Global(self, node: ast.Global | ast.Nonlocal) -> ast.AST:
        node.names = [self._r(n) for n in node.names]
        return node

    visit_Nonlocal = visit_Global

    def visit_MatchAs(self, node: ast.MatchAs) -> ast.AST:
        node.name = self._opt(node.name)
        self.generic_visit(node)
        return node

    def visit_MatchStar(self, node: ast.MatchStar) -> ast.AST:
        node.name = self._opt(node.name)
        return node

    def visit_MatchMapping(self, node: ast.MatchMapping) -> ast.AST:
        node.rest = self._opt(node.rest)
        self.generic_visit(node)
        return node


def rename(code: str) -> str:
    """Consistently rename user-defined functions, classes, parameters and locals.

    Builtins, imported names, attributes, methods, class attributes and
    dunder / name-mangled names are left alone, so behaviour is unchanged for
    ordinary code. Keyword arguments in calls to functions defined in the same
    file are renamed together with the parameters they bind.
    """
    tree = ast.parse(code)
    col = _Collector()
    col.visit(tree)
    taken = set(col.used)
    mapping: dict[str, str] = {}
    n = 0
    for name in col.defined:
        if name in mapping or name in col.keep or _skip(name):
            continue
        while True:
            n += 1
            new = f"v{n}"
            if new not in taken:
                break
        mapping[name] = new  # never an identifier already present in the file
    _Renamer(mapping, col).visit(tree)
    return ast.unparse(tree)


# --------------------------------------------------------------------------- #
# sort
# --------------------------------------------------------------------------- #
def sort_functions(code: str) -> str:
    """Put neighbouring functions and methods in alphabetical order."""
    src, tree = read(code)
    return reorder(Text(src, tree), tree, lambda fid: fid.rsplit("|", 1)[-1])[0]


ATTACKS = {"reformat": reformat, "strip": strip, "rename": rename, "sort": sort_functions}
