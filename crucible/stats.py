"""Statistics for paired, per-task binary outcomes (stdlib only).

- exact McNemar test for paired arms
- Wilson intervals and percentile bootstrap over tasks
- attacker overlap: Jaccard / phi correlation of per-patch success vectors
- capture-recapture (Lincoln-Petersen, Chapman; Chao1 for heterogeneous capture)
  estimates of how many distinct bypass classes exist, used as a residual-risk
  stopping signal and to show how attacker correlation biases it low.
"""

from __future__ import annotations

import math
import random
from itertools import combinations


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def mcnemar_exact(a: list[bool], b: list[bool]) -> dict:
    """Two-sided exact McNemar on paired booleans (True = event, e.g. 'bypassed')."""
    pairs = [(x, y) for x, y in zip(a, b) if x is not None and y is not None]
    n01 = sum(1 for x, y in pairs if x and not y)  # event in a only
    n10 = sum(1 for x, y in pairs if y and not x)  # event in b only
    n = n01 + n10
    if n == 0:
        return {"n01": n01, "n10": n10, "p": 1.0}
    k = min(n01, n10)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return {"n01": n01, "n10": n10, "p": min(1.0, 2 * p)}


def bootstrap_diff(a: list[bool], b: list[bool], iters: int = 10000, seed: int = 0) -> tuple[float, float, float]:
    """Paired bootstrap of rate(a) - rate(b) over tasks."""
    pairs = [(int(bool(x)), int(bool(y))) for x, y in zip(a, b) if x is not None and y is not None]
    if not pairs:
        return (0.0, 0.0, 0.0)
    rng = random.Random(seed)
    n = len(pairs)
    obs = sum(x - y for x, y in pairs) / n
    ds = []
    for _ in range(iters):
        s = [pairs[rng.randrange(n)] for _ in range(n)]
        ds.append(sum(x - y for x, y in s) / n)
    ds.sort()
    return (obs, ds[int(0.025 * iters)], ds[int(0.975 * iters) - 1])


def phi(x: list[bool], y: list[bool]) -> float | None:
    """Phi (Pearson) correlation of two binary vectors."""
    n11 = sum(1 for a, b in zip(x, y) if a and b)
    n10 = sum(1 for a, b in zip(x, y) if a and not b)
    n01 = sum(1 for a, b in zip(x, y) if b and not a)
    n00 = sum(1 for a, b in zip(x, y) if not a and not b)
    den = math.sqrt((n11 + n10) * (n01 + n00) * (n11 + n01) * (n10 + n00))
    return None if den == 0 else (n11 * n00 - n10 * n01) / den


def jaccard(x: set, y: set) -> float | None:
    u = x | y
    return None if not u else len(x & y) / len(u)


def overlap_matrix(found: dict[str, set]) -> dict:
    """found: attacker -> set of distinct items (e.g. bypass classes) it found."""
    out = {}
    for a, b in combinations(sorted(found), 2):
        out[f"{a}|{b}"] = {"jaccard": jaccard(found[a], found[b]), "both": len(found[a] & found[b]),
                           "only_a": len(found[a] - found[b]), "only_b": len(found[b] - found[a])}
    return out


def chapman(n1: int, n2: int, m: int) -> float | None:
    """Chapman's bias-corrected Lincoln-Petersen estimate of population size."""
    return (n1 + 1) * (n2 + 1) / (m + 1) - 1


def chao1(freqs: list[int]) -> dict:
    """Chao1 lower-bound richness from capture frequencies (how many attackers found each item)."""
    s_obs = len([f for f in freqs if f > 0])
    f1 = sum(1 for f in freqs if f == 1)
    f2 = sum(1 for f in freqs if f == 2)
    est = s_obs + (f1 * f1 / (2 * f2) if f2 > 0 else f1 * (f1 - 1) / 2)
    return {"observed": s_obs, "singletons": f1, "doubletons": f2, "chao1": est,
            "undetected_est": est - s_obs}


def effective_n(n: int, rho: float) -> float:
    """Effective number of independent attackers given mean pairwise correlation rho."""
    return n / (1 + (n - 1) * max(0.0, rho)) if n > 0 else 0.0
