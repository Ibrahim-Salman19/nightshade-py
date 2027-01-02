"""Finding, reading and writing Python files without disturbing them."""

from __future__ import annotations

import codecs
import fnmatch
import io
import os
import tempfile
import tokenize
from collections.abc import Iterable, Sequence
from pathlib import Path

_SKIP_DIRS = frozenset({"__pycache__", "node_modules"})


def python_files(root: Path, exclude: Sequence[str] = (), skip: Path | None = None) -> list[Path]:
    """The .py files under root in a stable order, or root itself if it is a file.

    Hidden directories, virtual environments (known by their ``pyvenv.cfg``, since
    a package may be called ``venv``) and caches are left out, as is the directory
    ``skip``. ``exclude`` holds glob patterns matched against the path
    relative to root and against each path component.
    """
    if root.is_file():
        return [root]
    if not root.is_dir():
        raise FileNotFoundError(f"no such file or directory: {root}")
    out: list[Path] = []
    skip = skip.resolve() if skip else None
    for here, dirs, files in os.walk(root):
        base = Path(here)
        dirs[:] = sorted(
            d
            for d in dirs
            if not d.startswith(".")
            and d not in _SKIP_DIRS
            and not (base / d / "pyvenv.cfg").is_file()
            and not _excluded((base / d).relative_to(root), exclude)
            and (skip is None or (base / d).resolve() != skip)
        )
        for name in sorted(files):
            path = base / name
            if name.endswith(".py") and not _excluded(path.relative_to(root), exclude):
                out.append(path)
    return out


def _excluded(rel: Path, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(rel.as_posix(), p) or fnmatch.fnmatch(rel.name, p) for p in patterns)


def read_text(path: Path) -> str:
    """A key or a list of names. Windows PowerShell writes ``>`` as UTF-16, and some
    editors put a byte order mark in front, which must not become part of the key."""
    raw = path.read_bytes()
    utf16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    return raw.decode("utf-16" if utf16 else "utf-8-sig")


def read_source(path: Path) -> tuple[str, str]:
    """(text, encoding), honouring a BOM or coding cookie and keeping line endings.

    Raises SyntaxError for an unknown encoding, UnicodeDecodeError for bytes that
    do not fit it and OSError if the file cannot be read.
    """
    raw = path.read_bytes()
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    return raw.decode(encoding), encoding


def write_source(path: Path, text: str, encoding: str, like: Path | None = None) -> None:
    """Write a file in one step, so an interrupted run never leaves half a file.

    Symbolic links are followed. Permissions come from ``like`` (default: the
    file being replaced).
    """
    write_bytes(path, text.encode(encoding), like)


def write_bytes(path: Path, data: bytes, like: Path | None = None) -> None:
    target = Path(os.path.realpath(path))
    target.parent.mkdir(parents=True, exist_ok=True)
    model = like or target
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".nightshade-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, model.stat().st_mode & 0o7777 if model.exists() else 0o644)
        os.replace(tmp, target)
    except BaseException:
        os.unlink(tmp)
        raise
