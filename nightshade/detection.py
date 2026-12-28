"""Detection: how strongly does code agree with a key, and could that be chance?

Reading is separate from scoring. The files are parsed once, and the evidence
can then be scored for any number of keys: the real one, the wrong keys of the
control, or one key for each person who received a copy.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from .core import KIND_NAMES, Site, active, collect_sites, key_bit
from .keys import key_bytes, recipient_key
from .matching import Original
from .order import count_in_order, distinct, sequences
from .stats import (
    P_WEAK,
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

    votes: list[Evidence]  # spelling: a site id and the bit it shows
    order: list[list[str]]  # function ids, one list per region, as written

    @property
    def pairs(self) -> int:
        """Neighbouring functions whose order can be compared."""
        return sum(len(seq) - 1 for seq in self.order)

    @property
    def best_p(self) -> float:
        """The p-value of code this size that agrees with the key everywhere."""
        n, sizes = len(self.votes), [len(seq) for seq in self.order]
        return _both(binom_pvalue(n, n), order_pvalue(self.pairs, sizes), n, self.pairs)


@dataclass(frozen=True)
class Files:
    """The evidence in a set of files."""

    names: list[str]
    found: list[Findings]
    pooled: Findings  # every distinct id once
    skipped: list[dict[str, str]]


def _analyse(code: str, original: Original | None) -> tuple[list[Site], Findings]:
    src, tree = read(code)
    try:
        sites = list(active(collect_sites(tree)))
        order = original.sequences(tree) if original else sequences(tree, Text(src, tree))
        return sites, Findings([(s.sid, s.bit) for s in sites], order)
    except (RecursionError, MemoryError) as exc:
        raise SourceError(TOO_DEEP) from exc


def read_files(files: Iterable[tuple[str, str]], original: Original | None = None) -> Files:
    """Collect the evidence in (name, code) pairs."""
    names, found, skipped = [], [], []
    for name, code in files:
        try:
            findings = _analyse(code, original)[1]
        except (SyntaxError, ValueError) as exc:
            skipped.append({"file": name, "error": describe_error(exc)})
            continue
        names.append(name)
        found.append(findings)
    pooled = Findings(majority_votes([f.votes for f in found]), distinct(f.order for f in found))
    return Files(names, found, pooled, skipped)


# --------------------------------------------------------------------------- #
# scoring
# --------------------------------------------------------------------------- #
def site_row(s: Site) -> dict[str, Any]:
    return {"line": s.line, "kind": s.kind, "kind_name": KIND_NAMES[s.kind]}


def order_report(key: bytes, order: Sequence[Sequence[str]]) -> dict[str, Any]:
    sizes = [len(seq) for seq in order]
    in_order = count_in_order(key, order)
    return {
        "functions": sum(sizes),
        "pairs": sum(sizes) - len(sizes),
        "in_order": in_order,
        "p": order_pvalue(in_order, sizes),
    }


def _both(site_p: float, order_p: float, n: int, pairs: int) -> float:
    """The two parts use unrelated outputs of the HMAC, so they are independent."""
    if not pairs:
        return site_p
    return fisher(site_p, order_p) if n else order_p


def _score(key: bytes, found: Findings) -> dict[str, Any]:
    n = len(found.votes)
    k = sum(key_bit(key, sid) == bit for sid, bit in found.votes)
    order = order_report(key, found.order)
    site_p = binom_pvalue(k, n)
    p = _both(site_p, order["p"], n, order["pairs"])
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
    tested = [(r["p"], f.best_p) for r, f in zip(rows, files.found, strict=True) if f.best_p < 1]
    out["pooled_p"] = out["p"]
    out["p"] = min(1.0, tries * combine(out["pooled_p"], [p for p, _ in tested]))
    best = min(1.0, tries * combine(files.pooled.best_p, [b for _, b in tested]))
    return {**out, "verdict": verdict(out["p"], best), "detected": detected(out["p"])}, rows


def detect(
    code: str, key: str, with_control: bool = True, original: Original | None = None
) -> dict[str, Any]:
    """Score how strongly one file carries the fingerprint of `key`.

    ``k`` of ``n`` sites and ``order["in_order"]`` of ``order["pairs"]``
    neighbouring functions agree with the key. ``p`` combines both.

    Functions are looked up by name. With ``original``, the source before it was
    marked, they are recognised by what they do, so renaming does not hide them.

    Raises SyntaxError or SourceError if the code cannot be read.
    """
    kb = key_bytes(key)
    sites, found = _analyse(code, original)
    out = _score(kb, found)
    out |= {"verdict": verdict(out["p"], found.best_p), "detected": detected(out["p"])}
    out["sites"] = [
        {**site_row(s), "bit": s.bit, "target": target, "match": s.bit == target}
        for s in sites
        for target in [key_bit(kb, s.sid)]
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
    n, pairs, sizes = len(found.votes), found.pairs, [len(seq) for seq in found.order]
    n_keys = max(100, min(1000, 200_000 // max(n + pairs, 1)))
    base = hashlib.sha256(key_bytes(key)).hexdigest()[:16]
    site_p = lru_cache(maxsize=None)(lambda k: binom_pvalue(k, n))
    order_p = lru_cache(maxsize=None)(lambda k: order_pvalue(k, sizes))
    scores = []
    for i in range(n_keys):
        kb = f"control:{i}:{base}".encode()
        k = sum(key_bit(kb, sid) == bit for sid, bit in found.votes)
        in_order = count_in_order(kb, found.order)
        scores.append((_both(site_p(k), order_p(in_order), n, pairs), k, in_order))
    ps, ks, orders = (sorted(column) for column in zip(*scores, strict=True))
    p_med = ps[n_keys // 2]
    return {
        "n": n,
        "k": ks[n_keys // 2],  # the median wrong key
        "k_max": ks[-1],
        "pairs": pairs,
        "in_order": orders[n_keys // 2],
        "p": p_med,
        "verdict": verdict(p_med, found.best_p),
        "keys": n_keys,
        "frac_p05": sum(p < P_WEAK for p in ps) / n_keys,
        # share of wrong keys scoring at least as well as the real key
        "p_empirical": (sum(p <= real_p for p in ps) + 1) / (n_keys + 1),
    }
