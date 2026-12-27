"""The statistics behind a detection: exact tails, verdicts and pooling.

The randomness in every test here comes from the key, not from the code. For a
key that was fixed before the suspicious code was seen, each distinct site id
gets an independent fair bit from HMAC-SHA256. That is what makes the p-values
exact whatever the coding style of the file under test.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence

MIN_SITES = 8  # below this even a perfect match is weak evidence
P_STRONG = 1e-3  # "detected"
P_VERY_STRONG = 1e-6
P_WEAK = 0.05
WEAK_ONE_IN = 20  # P_WEAK as an exact fraction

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


def critical_k(n: int, one_in: int) -> int:
    """The smallest k with P(X >= k) < 1/one_in, or n + 1 if there is none."""
    k, coeff, tail = n + 1, 1, 0  # tail is P(X >= k) in units of 2**-n
    while k > 0:
        tail += coeff
        if tail * one_in >= 1 << n:
            break
        k -= 1
        coeff = coeff * k // (n - k + 1)
    return k


def verdict(p: float, n: int) -> str:
    if n < MIN_SITES:
        return "too few sites to decide"
    if p < P_VERY_STRONG:
        return "watermark present (very strong evidence)"
    if p < P_STRONG:
        return "watermark present (strong evidence)"
    if p < P_WEAK:
        return "weak evidence, inconclusive"
    return "no evidence of this watermark"


def detected(p: float, n: int) -> bool:
    return n >= MIN_SITES and p < P_STRONG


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
