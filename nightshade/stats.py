"""The statistics behind a detection: exact tails, verdicts and pooling.

The randomness in every test here comes from the key, not from the code. For a
key that was fixed before the suspicious code was seen, each distinct site id
gets an independent fair bit from HMAC-SHA256. That is what makes the p-values
exact whatever the coding style of the file under test.
"""

from __future__ import annotations

import math
from bisect import bisect_left
from collections import Counter
from collections.abc import Iterable, Sequence
from functools import lru_cache
from itertools import combinations
from typing import Any

P_STRONG = 1e-3  # "detected"
P_VERY_STRONG = 1e-6
P_WEAK = 0.05

# One piece of evidence: (site id, the bit the code spells there).
Evidence = tuple[str, int]


def binom_pvalue(k: int, n: int) -> float:
    """P(X >= k) for X ~ Binomial(n, 1/2), computed exactly in integers."""
    if n <= 0 or k <= 0:
        return 1.0
    if k > n:
        return 0.0
    # Sum the shorter tail, updating one binomial coefficient as we go.
    upper = k > n // 2
    terms = n - k + 1 if upper else k
    coeff = total = 1  # C(n, 0)
    for j in range(1, terms):
        coeff = coeff * (n - j + 1) // j
        total += coeff
    if not upper:  # total is the lower tail P(X <= k - 1)
        total = (1 << n) - total
    return total / (1 << n)


# --------------------------------------------------------------------------- #
# order: how many functions can stay when the rest is moved into the key's order
# --------------------------------------------------------------------------- #
MAX_SEQUENCE = 200  # longer sequences are cut
_EXACT_SEQUENCE = 40  # functions; beyond this a sequence gets a slightly cautious law
_EXACT_TOTAL = 400  # functions in all sequences; beyond this Chernoff's bound is used


def longest_run(ranks: Sequence[Any]) -> int:
    """The most items that already stand in ascending order (not only neighbours)."""
    ends: list[Any] = []  # ends[k]: the smallest item that ends a run of k + 1
    for x in ranks:
        at = bisect_left(ends, x)
        ends[at : at + 1] = [x]
    return len(ends)


@lru_cache(maxsize=MAX_SEQUENCE + 1)
def _run_law(n: int) -> tuple[int, ...]:
    """How many of the n! orders of n items have a longest run of 0, 1, ... n.

    By the Robinson-Schensted correspondence, that is a sum over the ways to
    write n as a sum of rows, where the first row is as long as the run. Long
    sequences have too many of those. They get a law with more long runs than the
    true one: at most C(n, k) / k! of the orders have a run of k, because that is
    how many such runs an order has on average.
    """
    total = math.factorial(n)
    if n > _EXACT_SEQUENCE:
        at_least = [
            min(total, math.comb(n, k) * (total // math.factorial(k))) for k in range(n + 1)
        ]
        return tuple(a - b for a, b in zip(at_least, [*at_least[1:], 0], strict=True))
    counts = [0] * (n + 1)

    def add(rows: list[int], left: int) -> None:
        if left:
            for row in range(min(left, rows[-1] if rows else left), 0, -1):
                add([*rows, row], left - row)
            return
        feet = [row + len(rows) - 1 - i for i, row in enumerate(rows)]
        tableaux = total * math.prod(a - b for a, b in combinations(feet, 2))
        counts[rows[0] if rows else 0] += (tableaux // math.prod(map(math.factorial, feet))) ** 2

    add([], n)
    return tuple(counts)


def expected_run(n: int) -> float:
    """The longest run of a random order, on average. For display only."""
    if n > _EXACT_SEQUENCE:  # known asymptotics, good to 0.1 here
        return float(2 * n**0.5 - 1.7711 * n ** (1 / 6) + 0.55)
    return sum(k * c for k, c in enumerate(_run_law(n))) / math.factorial(n)


def order_pvalue(in_order: int, sizes: Sequence[int]) -> float:
    """P(at least this many functions in order) for random orders of the given sizes.

    ``in_order`` is the sum of the ``longest_run`` of every sequence. Under a key
    that is not the marking key every order of a sequence is equally likely,
    whatever the code. A function that was moved, renamed or added costs one.
    """
    sizes = [n for n in sizes if n > 1]
    moved = sum(sizes) - in_order
    if in_order <= len(sizes):
        return 1.0
    if moved < 0:
        return 0.0
    if sum(sizes) > _EXACT_TOTAL:
        return _order_bound(moved, sizes)
    poly, total = [1], 1  # poly[m]: orders in which m functions have to move
    for n in sizes:
        law = _run_law(n)[::-1]
        poly = [
            sum(poly[i] * law[m - i] for i in range(max(0, m - n), min(m + 1, len(poly))))
            for m in range(min(moved + 1, len(poly) + n))
        ]
        total *= math.factorial(n)
    return sum(poly) / total


@lru_cache(maxsize=MAX_SEQUENCE + 1)
def _moved_law(n: int) -> tuple[float, ...]:
    total = math.factorial(n)
    return tuple(c / total for c in reversed(_run_law(n)))


def _order_bound(moved: int, sizes: Sequence[int]) -> float:
    """Chernoff's bound on the same probability: never too small, and quick."""
    groups = Counter(sizes)

    def log_bound(t: float) -> float:
        z = math.exp(-t)
        out = t * moved
        for n, times in groups.items():
            value = 0.0
            for c in reversed(_moved_law(n)):
                value = value * z + c
            out += times * math.log(value)
        return out

    low, high = 0.0, 40.0
    for _ in range(80):  # log_bound is convex in t
        a, b = low + (high - low) / 3, high - (high - low) / 3
        if log_bound(a) < log_bound(b):
            high = b
        else:
            low = a
    return min(1.0, math.exp(min(0.0, log_bound((low + high) / 2))))


def fisher(p: float, q: float) -> float:
    """One p-value from two independent ones (Fisher's method)."""
    x = p * q
    return min(1.0, x * (1.0 - math.log(x))) if x > 0 else 0.0


def verdict(p: float, best: float) -> str:
    """The conclusion in words. ``best`` is the p-value a perfect copy would get."""
    if best >= P_STRONG:
        return "too little code to decide"
    if p < P_VERY_STRONG:
        return "watermark present (very strong evidence)"
    if p < P_STRONG:
        return "watermark present (strong evidence)"
    if p < P_WEAK:
        return "weak evidence, inconclusive"
    return "no evidence of this watermark"


def detected(p: float) -> bool:
    return p < P_STRONG


def majority_votes(files: Iterable[Sequence[Evidence]]) -> list[Evidence]:
    """Reduce many files to one vote per distinct site id.

    The same id occurs in many files (the first bare ``return`` of a file has
    the same id everywhere) and always gets the same key bit, so counting every
    occurrence as an independent coin flip would badly overstate the evidence.
    One majority vote per id keeps the binomial test exact. Ties carry no
    information and are dropped.
    """
    balance: Counter[str] = Counter()
    for evidence in files:
        for sid, bit in evidence:
            balance[sid] += 1 if bit else -1
    return [(sid, int(b > 0)) for sid, b in balance.items() if b]


def combine(pooled_p: float, file_ps: Sequence[float]) -> float:
    """One p-value for "some of this tree is marked".

    Takes the better of the pooled test and the best single file, and pays for
    having looked at all of them (Bonferroni). The bound holds whatever the
    dependence between the tests. For one file both tests are the same test.
    """
    if len(file_ps) <= 1:
        return pooled_p
    best_file = min(1.0, len(file_ps) * min(file_ps))
    return min(1.0, 2 * min(pooled_p, best_file))
