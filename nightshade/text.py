"""Source text: reading it, addressing it by AST positions and splicing edits."""

from __future__ import annotations

import ast
import warnings
from bisect import bisect_right
from collections.abc import Iterable
from typing import Any

Edit = tuple[int, int, str]  # replace source[start:end] with text

UNREADABLE = (SyntaxError, ValueError, RecursionError, MemoryError)


TOO_DEEP = "the code is nested too deeply to analyse"


class SourceError(ValueError):
    """The source cannot be analysed, for example because it is nested too deeply."""


# --------------------------------------------------------------------------- #
# reading source
# --------------------------------------------------------------------------- #
def describe_error(exc: Exception) -> str:
    """A one-line message about unreadable source, safe to show to a user."""
    if isinstance(exc, SyntaxError):
        where = f" (line {exc.lineno})" if exc.lineno else ""
        return f"SyntaxError: {exc.msg}{where}"
    return str(exc) or type(exc).__name__


def normalize(code: str) -> str:
    """Source as Python's tokenizer sees it: no BOM, LF endings, final newline."""
    src = code.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if src and not src.endswith("\n"):
        src += "\n"
    return src


def restore(marked: str, original: str) -> str:
    """Give marked text the BOM, line endings and final newline of the original."""
    if not original.endswith(("\n", "\r")):
        marked = marked.removesuffix("\n")
    crlf = original.count("\r\n")
    if crlf and crlf * 2 >= original.count("\n"):
        marked = marked.replace("\n", "\r\n")
    return "\ufeff" + marked if original.startswith("\ufeff") else marked


def parse(src: str) -> ast.Module:
    """ast.parse, without printing warnings about the user's own code."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return ast.parse(src)


def read(code: str) -> tuple[str, ast.Module]:
    """Normalised source and its tree. Raises SyntaxError or SourceError."""
    src = normalize(code)
    try:
        return src, parse(src)
    except (RecursionError, MemoryError) as exc:
        raise SourceError(TOO_DEEP) from exc


def compiles(src: str) -> bool:
    """True if the compiler accepts src. It rejects more than the parser does.

    Compiling does not run anything.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            compile(src, "<nightshade>", "exec", dont_inherit=True)
        return True
    except (*UNREADABLE, OverflowError):
        return False


# --------------------------------------------------------------------------- #
# text addressed by AST positions
# --------------------------------------------------------------------------- #
def is_word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def join(*parts: str) -> str:
    """Concatenate, adding a space where two words would otherwise fuse."""
    out = ""
    for p in parts:
        out += " " + p if out and p and is_word(out[-1]) and is_word(p[0]) else p
    return out


class Text:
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
        if new and a and is_word(self.src[a - 1]) and is_word(new[0]):
            new = " " + new
        if new and b < len(self.src) and is_word(self.src[b]) and is_word(new[-1]):
            new += " "
        return a, b, new


def splice(src: str, edits: Iterable[Edit]) -> str:
    out, pos = [], 0
    for a, b, new in sorted(edits):
        out += [src[pos:a], new]
        pos = b
    out.append(src[pos:])
    return "".join(out)
