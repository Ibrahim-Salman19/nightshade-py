"""Command line interface.

  nightshade keygen > my.key
  nightshade embed  src/ --key-file my.key --out marked/
  nightshade detect suspect/ --key-file my.key
  nightshade commit --key-file my.key

One copy per recipient, and whose copy leaked:

  nightshade embed src/ --key-file my.key --recipient alice --out for-alice/
  nightshade trace leaked/ --key-file my.key --recipients names.txt

``python -m nightshade`` works the same way.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, NoReturn

from . import __version__
from .detection import detect_many, trace
from .keys import commitment, generate_key, is_weak, marking_key_bytes, recipient_key
from .matching import Original, Recognised
from .sources import python_files, read_source, read_text, write_bytes, write_source
from .stats import detected
from .text import describe_error
from .watermark import embed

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
            text = sys.stdin.read() if stdin else read_text(Path(args.key_file))
        except (OSError, UnicodeDecodeError) as exc:
            _fail(f"cannot read the key file: {exc}")
        key = text.removeprefix("\ufeff").strip("\r\n")
    else:
        key = args.key or os.environ.get(KEY_ENV, "")
    if not key:
        _fail(f"no key: use --key-file or --key, or set {KEY_ENV}")
    return key


def _marking_key(args: argparse.Namespace) -> str:
    """The key to mark with. For a recipient, it is derived from the owner's key."""
    key = _key(args)
    try:
        marking_key_bytes(key)
        marking = _derive(key, args.recipient) if args.recipient is not None else key
    except ValueError as exc:
        _fail(str(exc))
    if is_weak(key):
        _warn("this key is short enough to guess; `nightshade keygen` makes a strong one")
    return marking


def _files(args: argparse.Namespace, root: Path, skip: Path | None = None) -> list[Path]:
    try:
        files = python_files(root, args.exclude, skip)
    except OSError as exc:
        _fail(str(exc))
    if not files:
        _fail(f"no Python files under {root}")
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
    for f in _files(args, args.path, skip=args.out):
        out = args.out / f.relative_to(base) if args.out else f
        try:
            text, encoding = read_source(f)
            r = embed(text, key, reorder=not args.keep_order)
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
        order = r["order"]
        rows.append(
            {
                "file": str(f),
                **{k: r[k] for k in ("n_sites", "n_set", "n_flipped")},
                "n_moved": order["moved"],
                "n_movable": order["functions"],
            }
        )
        say(
            f"mark  {f}: {r['n_set']}/{r['n_sites']} sites set, {r['n_flipped']} edits, "
            f"{_count(order['moved'], 'function')} moved"
        )

    done = [r for r in rows if "error" not in r]
    counted = ("n_sites", "n_set", "n_flipped", "n_moved", "n_movable")
    total = {k: sum(r[k] for r in done) for k in counted}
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
        whose = "your key" if args.recipient is None else f"the key of {args.recipient!r}"
        print(f"\n{total['n_set']}/{total['n_sites']} sites in {where} {verb} {whose}.")
        print(f"key commitment (safe to publish): {commitment(key)}")
        print("Keep the key itself secret and backed up: detection needs it.")
    return 0 if done else EXIT_ERROR


def _sources(
    args: argparse.Namespace, root: Path, unreadable: list[dict[str, str]]
) -> Iterator[tuple[str, str]]:
    for f in _files(args, root):
        try:
            yield str(f), read_source(f)[0]
        except (SyntaxError, ValueError, OSError) as exc:
            unreadable.append({"file": str(f), "error": describe_error(exc)})


def _original(args: argparse.Namespace) -> Original | None:
    if args.original is None:
        return None
    unreadable: list[dict[str, str]] = []
    original = Original(_sources(args, args.original, unreadable), reorder=not args.keep_order)
    for s in original.skipped + unreadable:
        _warn(f"skipped {s['file']}: {s['error']}")
    if original.empty:
        _fail(f"nothing to compare with under {args.original}")
    return original


def cmd_detect(args: argparse.Namespace) -> int:
    key = _key(args)
    if args.recipient is not None:
        key = _derive(key, args.recipient)
    unreadable: list[dict[str, str]] = []
    original = _original(args)
    r = detect_many(_sources(args, args.path, unreadable), key, original=original)
    r["skipped"] += unreadable
    if args.json:
        json.dump(r, sys.stdout, indent=2)
        print()
    else:
        _print_detection(r, args.verbose)
        if original:
            known = f"{r['order']['functions']} of {original.movable}"
            print(f"original   {known} movable functions recognised")
    return EXIT_NOT_DETECTED if args.exit_code and not r["detected"] else 0


def _print_detection(r: dict[str, Any], verbose: bool) -> None:
    for s in r["skipped"]:
        _warn(f"skipped {s['file']}: {s['error']}")
    files = r["files"]
    if verbose:
        for row in files:
            print(f"{_evidence(row)}  p={_fmt_p(row['p'])}  {row['file']}")
            if len(files) == 1 or detected(row["p"]):
                _print_recognised(row.get("recognised", []))
        print()
    order, control = r["order"], r["control"]
    print(f"files      {len(files)}")
    print(f"sites      {_rate(r['k'], r['n'])}  p = {_fmt_p(r['site_p'])}")
    print(f"order      {_stand(order)}  p = {_fmt_p(order['p'])}")
    if len(files) > 1:
        best = min(files, key=lambda row: row["p"])
        print(f"best file  {_evidence(best)}  p = {_fmt_p(best['p'])}  {best['file']}")
    if r["n"] or order["functions"]:
        print(
            f"control    {control['keys']} wrong keys: "
            f"{100 * control['frac_p05']:.1f}% reach p < 0.05 (chance: 5%)"
        )
    print(f"p-value    {_fmt_p(r['p'])}")
    print(f"verdict    {r['verdict']}")


def _print_recognised(names: list[Recognised]) -> None:
    """Which function is which of the original. The key plays no part in this."""
    width = max((len(f["name"]) for f in names), default=0)
    for f in names:
        note = "" if f["clear"] else "  (a guess)"
        print(f"  {f['line']:5}  {f['name']:{width}}  <- {f['file']}: {f['original']}{note}")


def _rate(k: int, n: int) -> str:
    return f"{k}/{n} match ({100 * k / n:.1f}%, chance: 50%)" if n else "nothing to compare"


def _stand(order: dict[str, Any]) -> str:
    n = order["functions"]
    if not n:
        return "nothing to compare"
    return f"{order['in_order']}/{n} functions in your key's order (chance: {order['chance']:g})"


def _evidence(row: dict[str, Any]) -> str:
    order = row["order"]
    return f"sites {row['k']}/{row['n']}, order {order['in_order']}/{order['functions']}"


def _derive(key: str, recipient: str) -> str:
    try:
        return recipient_key(key, recipient)
    except ValueError as exc:
        _fail(str(exc))


def _recipients(args: argparse.Namespace) -> list[str]:
    names = list(args.recipient)
    if args.recipients:
        try:
            lines = read_text(Path(args.recipients)).splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            _fail(f"cannot read the list of recipients: {exc}")
        names += [line.strip() for line in lines if line.strip() and line.strip()[0] != "#"]
    if not names:
        _fail("no recipients: use --recipient NAME or --recipients FILE")
    return names


def cmd_trace(args: argparse.Namespace) -> int:
    key = _key(args)
    unreadable: list[dict[str, str]] = []
    try:
        files = _sources(args, args.path, unreadable)
        r = trace(files, key, _recipients(args), original=_original(args))
    except ValueError as exc:
        _fail(str(exc))
    r["skipped"] += unreadable
    if args.json:
        json.dump(r, sys.stdout, indent=2)
        print()
    else:
        for s in r["skipped"]:
            _warn(f"skipped {s['file']}: {s['error']}")
        for row in r["recipients"][:10]:
            mark = "->" if row["detected"] else "  "
            print(f"{mark} p={_fmt_p(row['p'])}  {_evidence(row)}  {row['recipient']}")
        tried = _count(len(r["recipients"]), "recipient")
        found = ", ".join(r["matches"]) or "none of them"
        print(f"\ntried {tried} on {_count(r['files'], 'file')}; p counts every one tried")
        print(f"copy given to: {found}")
    return EXIT_NOT_DETECTED if args.exit_code and not r["matches"] else 0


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

    one = argparse.ArgumentParser(add_help=False)
    one.add_argument(
        "--recipient",
        metavar="NAME",
        help="use the key of one recipient's copy, derived from yours (see `trace`)",
    )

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

    e = sub.add_parser("embed", parents=[tree, keys, one], help="fingerprint a file or directory")
    e.add_argument(
        "--out",
        type=Path,
        metavar="DIR",
        help="write the Python files here (default: rewrite in place)",
    )
    e.add_argument(
        "--keep-order",
        action="store_true",
        help="do not reorder functions (this leaves less evidence)",
    )
    e.add_argument("--dry-run", action="store_true", help="report, but write nothing")
    e.set_defaults(fn=cmd_embed)

    d = sub.add_parser("detect", parents=[tree, keys, one], help="test code for your fingerprint")
    d.add_argument("-v", "--verbose", action="store_true", help="list every file")
    d.set_defaults(fn=cmd_detect)

    t = sub.add_parser(
        "trace", parents=[tree, keys], help="find out which recipient's copy this code is"
    )
    t.add_argument(
        "--recipient", action="append", default=[], metavar="NAME", help="try this one (repeatable)"
    )
    t.add_argument("--recipients", metavar="FILE", help="try every name in FILE, one per line")
    t.set_defaults(fn=cmd_trace)

    for command in (d, t):
        command.add_argument(
            "--original",
            type=Path,
            metavar="PATH",
            help="your source, marked or not: often finds the mark in renamed and reworked code",
        )
        command.add_argument(
            "--keep-order",
            action="store_true",
            help="with --original: the copy was marked with --keep-order",
        )
        command.add_argument(
            "--exit-code",
            action="store_true",
            help=f"exit with status {EXIT_NOT_DETECTED} if no fingerprint is detected",
        )

    sub.add_parser("keygen", help="print a new random key").set_defaults(fn=cmd_keygen)
    c = sub.add_parser("commit", parents=[keys, one], help="print the publishable hash of your key")
    c.set_defaults(fn=cmd_commit)
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # names in the code can be in any script
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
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
