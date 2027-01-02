"""Detection: how strongly does code agree with a key, and could that be chance?

Reading is separate from scoring. The files are parsed once, and the evidence
can then be scored for any number of keys: the real one, the wrong keys of the
control, or one key for each person who received a copy.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from .alignment import Shared
from .core import KIND_NAMES, Site, active, collect_sites, key_bit
from .keys import key_bytes, recipient_key
from .matching import Original, Recognised
from .order import count_in_order, distinct, sequences
from .stats import (
    LONGEST_RUN,
    NEIGHBOURS,
    P_WEAK,
    Count,
    Evidence,
    binom_pvalue,
    combine,
    detected,
    fisher,
    majority_votes,
    order_pvalue,
    verdict,
)
from .text import TOO_DEEP, SourceError, Text, describe_error, read

MAX_RECIPIENTS = 100_000


# --------------------------------------------------------------------------- #
# evidence
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Findings:
    """Everything in one file, or one group of files, that can carry a mark."""

    order: list[list[str]]  # function ids, one list per region, as written
    spelled: list[Evidence]  # a site id and the bit it shows
    # With the original: the sites that stem from it, and the bit each shows here.
    shared: list[tuple[Shared, list[int]]] | None = None
    names: list[Recognised] = field(default_factory=list)

    def votes(self, key: bytes) -> list[Evidence]:
        """The site ids to test, each one once, and the bits they show."""
        if self.shared is None:
            return self.spelled
        return majority_votes(
            [(sid, bits[here]) for sid, here in shared.ids(key)] for shared, bits in self.shared
        )

    @property
    def functions(self) -> int:
        """Functions whose order can be compared."""
        return sum(len(seq) for seq in self.order)

    @property
    def count(self) -> Count:
        """How to count those that stand in the key's order. The key has no say."""
        return NEIGHBOURS if self.shared is None else LONGEST_RUN

    def best_p(self, n: int) -> float:
        """The p-value of code with ``n`` sites that agrees with the key everywhere."""
        sizes = [len(seq) for seq in self.order]
        order_p = order_pvalue(self.functions, sizes, self.count)
        return _both(binom_pvalue(n, n), order_p, n, self.functions)


@dataclass(frozen=True)
class Files:
    """The evidence in a set of files."""

    names: list[str]
    found: list[Findings]
    pooled: Findings  # every distinct id once
    skipped: list[dict[str, str]]


def _analyse(code: str, original: Original | None) -> tuple[list[Site], Findings, Findings]:
    """The sites, the findings, and those of them that count among many files."""
    src, tree = read(code)
    try:
        if original is None:
            sites = list(active(collect_sites(tree)))
            order = sequences(tree, Text(src, tree))
            found = Findings(order, [(s.sid, s.bit) for s in sites])
            return sites, found, found
        sites, *compared = original.compare(tree)
        bits = [site.bit for site in sites]
        found, sure = (
            Findings(c.order, [], [(s, bits) for s in c.shared], c.names) for c in compared
        )
        return sites, found, sure
    except (RecursionError, MemoryError) as exc:
        raise SourceError(TOO_DEEP) from exc


def read_files(files: Iterable[tuple[str, str]], original: Original | None = None) -> Files:
    """Collect the evidence in (name, code) pairs."""
    names, found, sure, skipped = [], [], [], []
    for name, code in files:
        try:
            _, findings, among_many = _analyse(code, original)
        except (SyntaxError, ValueError) as exc:
            skipped.append({"file": name, "error": describe_error(exc)})
            continue
        names.append(name)
        found.append(findings)
        sure.append(among_many)
    pool = sure if len(found) > 1 else found
    pooled = Findings(
        distinct(f.order for f in pool),
        majority_votes(f.spelled for f in pool),
        None if original is None else [s for f in pool for s in f.shared or ()],
    )
    return Files(names, found, pooled, skipped)


# --------------------------------------------------------------------------- #
# scoring
# --------------------------------------------------------------------------- #
def site_row(s: Site) -> dict[str, Any]:
    return {"line": s.line, "kind": s.kind, "kind_name": KIND_NAMES[s.kind]}


def order_report(
    key: bytes, order: Sequence[Sequence[str]], count: Count = NEIGHBOURS
) -> dict[str, Any]:
    sizes = [len(seq) for seq in order]
    in_order = count_in_order(key, order, count)
    return {
        "functions": sum(sizes),
        "chance": round(sum(map(count.expected, sizes)), 1),
        "in_order": in_order,
        "p": order_pvalue(in_order, sizes, count),
    }


def _both(site_p: float, order_p: float, n: int, functions: int) -> float:
    """The two parts use unrelated outputs of the HMAC, so they are independent."""
    if not functions:
        return site_p
    return fisher(site_p, order_p) if n else order_p


def _score(key: bytes, found: Findings) -> dict[str, Any]:
    votes = found.votes(key)
    n, k = len(votes), sum(key_bit(key, sid) == bit for sid, bit in votes)
    order = order_report(key, found.order, found.count)
    site_p = binom_pvalue(k, n)
    p = _both(site_p, order["p"], n, order["functions"])
    return {"n": n, "k": k, "site_p": site_p, "order": order, "p": p}


def _score_files(
    key: bytes, files: Files, tries: int = 1
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The result for all files together, and one row for each file.

    ``tries`` is how many keys are being tried on the same files.
    """
    rows = [
        {"file": name, **_score(key, found)}
        for name, found in zip(files.names, files.found, strict=True)
    ]
    out = _score(key, files.pooled)
    bests = [f.best_p(r["n"]) for r, f in zip(rows, files.found, strict=True)]
    tested = [(r["p"], best) for r, best in zip(rows, bests, strict=True) if best < 1]
    out["pooled_p"] = out["p"]
    out["p"] = min(1.0, tries * combine(out["pooled_p"], [p for p, _ in tested]))
    best = min(1.0, tries * combine(files.pooled.best_p(out["n"]), [b for _, b in tested]))
    return {**out, "verdict": verdict(out["p"], best), "detected": detected(out["p"])}, rows


def detect(
    code: str, key: str, with_control: bool = True, original: Original | None = None
) -> dict[str, Any]:
    """Score how strongly one file carries the fingerprint of `key`.

    ``k`` of ``n`` sites and ``order["in_order"]`` of ``order["functions"]``
    functions stand as the key says. ``p`` combines both.

    Pass ``original``, your own source, whenever you have it. Functions are then
    recognised by what they do, and only what stems from the original is scored.
    That often finds the mark in code that was renamed, reordered or reworked.
    ``recognised`` lists which function here was taken for which one of yours.

    Raises SyntaxError or SourceError if the code cannot be read.
    """
    kb = key_bytes(key)
    sites, found, _ = _analyse(code, original)
    out = _score(kb, found)
    out |= {"verdict": verdict(out["p"], found.best_p(out["n"])), "detected": detected(out["p"])}
    ids = [(s.sid, s) for s in sites]
    if found.shared is not None:
        out["recognised"] = found.names
        ids = [(sid, sites[here]) for shared, _ in found.shared for sid, here in shared.ids(kb)]
        ids.sort(key=lambda pair: pair[1].line)
    out["sites"] = [
        {**site_row(s), "bit": s.bit, "target": target, "match": s.bit == target}
        for sid, s in ids
        for target in [key_bit(kb, sid)]
    ]
    if with_control:
        out["control"] = wrong_key_control(found, key, out["p"])
    return out


def detect_many(
    files: Iterable[tuple[str, str]],
    key: str,
    with_control: bool = True,
    original: Original | None = None,
) -> dict[str, Any]:
    """Score a whole tree, given (name, code) pairs.

    ``n``, ``k``, ``order`` and ``pooled_p`` count every distinct site id and
    function id once, because the key treats the same id the same way in every
    file. ``p`` also considers the best single file, so one copied file in a
    large unrelated tree is found too, and is corrected for the number of files
    tried. ``original`` works as in ``detect``.
    """
    kb = key_bytes(key)
    evidence = read_files(files, original)
    out, rows = _score_files(kb, evidence)
    out |= {"files": rows, "skipped": evidence.skipped}
    if original is not None:
        for row, found in zip(rows, evidence.found, strict=True):
            row["recognised"] = found.names
    if with_control:
        out["control"] = wrong_key_control(evidence.pooled, key, out["pooled_p"])
    return out


def trace(
    files: Iterable[tuple[str, str]],
    master: str,
    recipients: Iterable[str],
    original: Original | None = None,
) -> dict[str, Any]:
    """Which recipient's copy is this?

    Every recipient's key is tried. ``p`` is multiplied by the number of keys
    tried, so a long list does not make a false accusation more likely.
    ``matches`` holds the recipients whose copy was found, best first.
    ``original`` works as in ``detect``.
    """
    names = list(dict.fromkeys(recipients))
    if not names:
        raise ValueError("no recipients to compare with")
    if len(names) > MAX_RECIPIENTS:
        raise ValueError(f"more than {MAX_RECIPIENTS} recipients")
    keys = [key_bytes(recipient_key(master, name)) for name in names]
    evidence = read_files(files, original)
    rows = [
        {"recipient": name, **_score_files(key, evidence, tries=len(names))[0]}
        for name, key in zip(names, keys, strict=True)
    ]
    rows.sort(key=lambda r: r["p"])
    return {
        "recipients": rows,
        "matches": [r["recipient"] for r in rows if r["detected"]],
        "files": len(evidence.names),
        "skipped": evidence.skipped,
    }


def wrong_key_control(found: Findings, key: str, real_p: float) -> dict[str, Any]:
    """Score the same code under many wrong keys: the detector's measured null.

    One wrong key is a single coin-flip draw and can land high by luck. Many
    keys show what chance looks like for this exact code, and how often a wrong
    key would wrongly reach p < 0.05 (it should be about 5%).
    Keys are derived from the real key, so results are reproducible.
    """
    n = len(found.votes(key_bytes(key)))
    functions, sizes = found.functions, [len(seq) for seq in found.order]
    n_keys = max(100, min(1000, 200_000 // max(n + functions, 1)))
    base = hashlib.sha256(key_bytes(key)).hexdigest()[:16]
    site_p = lru_cache(maxsize=None)(binom_pvalue)
    order_p = lru_cache(maxsize=None)(lambda k: order_pvalue(k, sizes, found.count))
    scores = []
    for i in range(n_keys):
        kb = f"control:{i}:{base}".encode()
        votes = found.votes(kb)
        k = sum(key_bit(kb, sid) == bit for sid, bit in votes)
        in_order = count_in_order(kb, found.order, found.count)
        p = _both(site_p(k, len(votes)), order_p(in_order), len(votes), functions)
        scores.append((p, k, in_order))
    ps, ks, orders = (sorted(column) for column in zip(*scores, strict=True))
    p_med = ps[n_keys // 2]
    return {
        "n": n,
        "k": ks[n_keys // 2],  # the median wrong key
        "k_max": ks[-1],
        "functions": functions,
        "in_order": orders[n_keys // 2],
        "p": p_med,
        "verdict": verdict(p_med, found.best_p(n)),
        "keys": n_keys,
        "frac_p05": sum(p < P_WEAK for p in ps) / n_keys,
        # share of wrong keys scoring at least as well as the real key
        "p_empirical": (sum(p <= real_p for p in ps) + 1) / (n_keys + 1),
    }
