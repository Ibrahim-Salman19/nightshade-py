"""Command line interface.

  nightshade keygen > my.key
  nightshade embed  src/ --key-file my.key --out marked/
  nightshade detect suspect/ --key-file my.key
  nightshade commit --key-file my.key

``python -m nightshade`` works the same way.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, NoReturn

from . import __version__
from .keys import commitment, generate_key, is_weak, marking_key_bytes
from .sources import python_files, read_source, write_bytes, write_source
from .watermark import describe_error, detect_many, embed

KEY_ENV = "NIGHTSHADE_KEY"
EXIT_NOT_DETECTED = 1
EXIT_ERROR = 2


def _fail(message: str) -> NoReturn:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(EXIT_ERROR)


def _warn(message: str) -> None:
    print(f"warning: {message}", file=sys.stderr)


def _key(args: argparse.Namespace) -> str:
    if args.key_file:
        try:
            stdin = args.key_file == "-"
            text = sys.stdin.read() if stdin else Path(args.key_file).read_text("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            _fail(f"cannot read the key file: {exc}")
        key = text.strip("\r\n")
    else:
        key = args.key or os.environ.get(KEY_ENV, "")
    if not key:
        _fail(f"no key: use --key-file or --key, or set {KEY_ENV}")
    return key


def _marking_key(args: argparse.Namespace) -> str:
    key = _key(args)
    try:
        marking_key_bytes(key)
    except ValueError as exc:
        _fail(str(exc))
    if is_weak(key):
        _warn("this key is short enough to guess; `nightshade keygen` makes a strong one")
    return key


def _files(args: argparse.Namespace, skip: Path | None = None) -> list[Path]:
    try:
        files = python_files(args.path, args.exclude, skip)
    except OSError as exc:
        _fail(str(exc))
    if not files:
        _fail(f"no Python files under {args.path}")
    return files


def _fmt_p(p: float) -> str:
    return f"{p:.3e}" if p else "< 1e-300"


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #
def cmd_embed(args: argparse.Namespace) -> int:
    key = _marking_key(args)
    base = args.path if args.path.is_dir() else args.path.parent
    rows: list[dict[str, Any]] = []
    say = (lambda *_: None) if args.json else print
    for f in _files(args, skip=args.out):
        out = args.out / f.relative_to(base) if args.out else f
        try:
            text, encoding = read_source(f)
            r = embed(text, key)
            if not r["equivalent"]:  # cannot happen: every edit is verified
                raise ValueError("equivalence check failed")
        except (SyntaxError, ValueError, OSError) as exc:
            rows.append({"file": str(f), "error": describe_error(exc)})
            _warn(f"left {f} as it is: {describe_error(exc)}")
            if args.out and not args.dry_run and f.exists():
                write_bytes(out, f.read_bytes(), like=f)  # keep the output tree complete
            continue
        if not args.dry_run and (args.out or r["marked"] != text):
            write_source(out, r["marked"], encoding, like=f)
        rows.append({"file": str(f), **{k: r[k] for k in ("n_sites", "n_set", "n_flipped")}})
        say(f"mark  {f}: {r['n_set']}/{r['n_sites']} sites set, {r['n_flipped']} edits")

    done = [r for r in rows if "error" not in r]
    total = {k: sum(r[k] for r in done) for k in ("n_sites", "n_set", "n_flipped")}
    if args.json:
        json.dump(
            {"files": rows, **total, "commitment": commitment(key), "dry_run": args.dry_run},
            sys.stdout,
            indent=2,
        )
        print()
    else:
        verb = "would carry" if args.dry_run else "carry"
        where = _count(len(done), "file")
        print(f"\n{total['n_set']}/{total['n_sites']} sites in {where} {verb} your key.")
        print(f"key commitment (safe to publish): {commitment(key)}")
        print("Keep the key itself secret and backed up: detection needs it.")
    return 0 if done else EXIT_ERROR


def cmd_detect(args: argparse.Namespace) -> int:
    key = _key(args)
    unreadable: list[dict[str, str]] = []

    def sources() -> Iterator[tuple[str, str]]:
        for f in _files(args):
            try:
                yield str(f), read_source(f)[0]
            except (SyntaxError, ValueError, OSError) as exc:
                unreadable.append({"file": str(f), "error": describe_error(exc)})

    r = detect_many(sources(), key)
    r["skipped"] += unreadable
    if args.json:
        json.dump(r, sys.stdout, indent=2)
        print()
    else:
        _print_detection(r, args.verbose)
    return EXIT_NOT_DETECTED if args.exit_code and not r["detected"] else 0


def _print_detection(r: dict[str, Any], verbose: bool) -> None:
    for s in r["skipped"]:
        _warn(f"skipped {s['file']}: {s['error']}")
    files = r["files"]
    if verbose:
        for row in files:
            print(f"{row['k']:4d}/{row['n']:<4d} p={_fmt_p(row['p'])}  {row['file']}")
        print()
    n, k, control = r["n"], r["k"], r["control"]
    rate = f"{100 * k / n:.1f}%" if n else "none"
    unit = "sites" if len(files) == 1 else "distinct sites"
    print(f"matched    {k}/{n} {unit} ({rate}) in {_count(len(files), 'file')}")
    if len(files) > 1:
        best = min(files, key=lambda row: row["p"])
        print(f"best file  {best['k']}/{best['n']}, p = {_fmt_p(best['p'])}  {best['file']}")
    if n:
        print(
            f"control    {control['keys']} wrong keys: median {100 * control['k'] / n:.1f}%, "
            f"{100 * control['frac_p05']:.1f}% reach p < 0.05 (chance: 5%)"
        )
    print(f"p-value    {_fmt_p(r['p'])}")
    print(f"verdict    {r['verdict']}")


def cmd_keygen(_: argparse.Namespace) -> int:
    print(generate_key())
    return 0


def cmd_commit(args: argparse.Namespace) -> int:
    print(commitment(_marking_key(args)))
    return 0


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="nightshade", description="Keyed provenance fingerprints for Python code."
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True, metavar="command")

    keys = argparse.ArgumentParser(add_help=False)
    group = keys.add_mutually_exclusive_group()
    group.add_argument("--key-file", metavar="FILE", help="read the key from FILE ('-' for stdin)")
    group.add_argument(
        "--key",
        help=f"the key itself, visible in the process list (prefer --key-file or {KEY_ENV})",
    )

    tree = argparse.ArgumentParser(add_help=False)
    tree.add_argument("path", type=Path, help="a Python file or a directory")
    tree.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="leave out matching files or directories (repeatable)",
    )
    tree.add_argument("--json", action="store_true", help="print a machine-readable report")

    e = sub.add_parser("embed", parents=[tree, keys], help="fingerprint a file or directory")
    e.add_argument(
        "--out",
        type=Path,
        metavar="DIR",
        help="write the Python files here (default: rewrite in place)",
    )
    e.add_argument("--dry-run", action="store_true", help="report, but write nothing")
    e.set_defaults(fn=cmd_embed)

    d = sub.add_parser("detect", parents=[tree, keys], help="test code for your fingerprint")
    d.add_argument("-v", "--verbose", action="store_true", help="list every file")
    d.add_argument(
        "--exit-code",
        action="store_true",
        help=f"exit with status {EXIT_NOT_DETECTED} if the fingerprint is not detected",
    )
    d.set_defaults(fn=cmd_detect)

    sub.add_parser("keygen", help="print a new random key").set_defaults(fn=cmd_keygen)
    c = sub.add_parser("commit", parents=[keys], help="print the publishable hash of your key")
    c.set_defaults(fn=cmd_commit)
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # Long chains of operators nest deeply; the default limit of 1000 is low for them.
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 5000))
    try:
        return int(args.fn(args))
    except BrokenPipeError:  # output piped into `head`
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_ERROR
    except OSError as exc:
        _fail(str(exc))
    except KeyboardInterrupt:
        return 130
