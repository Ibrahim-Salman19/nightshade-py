"""The statistics behind a detection: exact tails, verdicts and pooling.

The randomness in every test here comes from the key, not from the code. For a
key that was fixed before the suspicious code was seen, each distinct site id
gets an independent fair bit from HMAC-SHA256. That is what makes the p-values
exact whatever the coding style of the file under test.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Sequence
from functools import lru_cache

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
# order: how many neighbours stand in the key's order
# --------------------------------------------------------------------------- #
MAX_SEQUENCE = 200  # longer sequences are cut, which loses one pair per cut
_EXACT_LIMIT = 400  # functions; beyond this a tight upper bound is used


@lru_cache(maxsize=MAX_SEQUENCE + 1)
def _eulerian(n: int) -> tuple[int, ...]:
    """How many permutations of n items have 0, 1, ... n - 1 descents."""
    row = [1]
    for m in range(2, n + 1):
        row = [
            (d + 1) * (row[d] if d < m - 1 else 0) + (m - d) * (row[d - 1] if d else 0)
            for d in range(m)
        ]
    return tuple(row)


def order_pvalue(in_order: int, sizes: Sequence[int]) -> float:
    """P(at least this many neighbours in order) for random orders of the given sizes.

    Under a key that is not the marking key every order of a sequence is equally
    likely, so descents follow the Eulerian numbers, whatever the code. Counting
    descents rather than comparing all pairs forgives local damage: an inserted
    or renamed function, or two regions run together, costs one descent at most.
    """
    sizes = [n for n in sizes if n > 1]
    descents = sum(n - 1 for n in sizes) - in_order
    if not sizes or in_order <= 0:
        return 1.0
    if descents < 0:
        return 0.0
    if sum(sizes) > _EXACT_LIMIT:
        return _order_bound(descents, sizes)
    poly, total = [1], 1
    for n in sizes:
        row = _eulerian(n)
        poly = [
            sum(poly[i] * row[d - i] for i in range(max(0, d - n + 1), min(d + 1, len(poly))))
            for d in range(min(descents + 1, len(poly) + n - 1))
        ]
        total *= math.factorial(n)
    return sum(poly) / total


@lru_cache(maxsize=MAX_SEQUENCE + 1)
def _descent_law(n: int) -> tuple[float, ...]:
    total = math.factorial(n)
    return tuple(c / total for c in _eulerian(n))


def _order_bound(descents: int, sizes: Sequence[int]) -> float:
    """Chernoff's bound on the same probability: never too small, and quick."""
    groups = Counter(sizes)

    def log_bound(t: float) -> float:
        z = math.exp(-t)
        out = t * descents
        for n, times in groups.items():
            value = 0.0
            for c in reversed(_descent_law(n)):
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
