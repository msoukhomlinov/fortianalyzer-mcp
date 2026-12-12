"""Two-sample tests for comparing counts over windows of different length (stdlib only).

``poisson_rate_test`` is the conditional (exact) two-sample Poisson rate test. Counts
``k1`` over ``t1`` hours and ``k2`` over ``t2`` hours come from the same rate when,
given ``n = k1 + k2``, ``k1`` is Binomial(n, p) with ``p = t1 / (t1 + t2)``. Equal
exposures give p = 0.5; unequal ones shift p, so a longer window is expected to hold
proportionally more events and only the surplus beyond that counts as a change. The
two-sided p-value sums every outcome no more likely than the observed one. The normal
approximation to the same binomial is used only when n > ``EXACT_MAX_N`` AND both
expected counts n*p and n*(1-p) are at least ``NORMAL_MIN_EXPECTED`` (10): a lopsided
exposure (1 h against 720 h) leaves one expected count small and the approximation
then overstates significance. Otherwise the exact sum runs, in log space, from 0 up to
the mean of the smaller side plus 40 standard deviations (the mass beyond is below
1e-30), so the work stays bounded for any n.

``two_proportion_test`` is the pooled two-proportion z-test, for ratios such as the
deny rate.
"""

from __future__ import annotations

import math

EXACT_MAX_N = 2000
NORMAL_MIN_EXPECTED = 10
#: Pooled two-proportion cells (expected successes and failures per side) below this are
#: too small for the z approximation.
PROPORTION_MIN_EXPECTED = 10
#: Per-metric significance level. Entity tables divide it by the number of rows.
ALPHA = 0.01
POISSON_METHOD = (
    "two-sample Poisson rate test (conditional binomial, exposure-weighted; "
    f"exact unless n>{EXACT_MAX_N} events with both expected counts >={NORMAL_MIN_EXPECTED}, "
    "then normal approximation)"
)
PROPORTION_METHOD = "two-proportion z-test (pooled)"


def _log_pmf(i: int, n: int, p: float) -> float:
    return (
        math.lgamma(n + 1)
        - math.lgamma(i + 1)
        - math.lgamma(n - i + 1)
        + i * math.log(p)
        + (n - i) * math.log1p(-p)
    )


def poisson_rate_test(k1: int, t1: float, k2: int, t2: float) -> float:
    """Two-sided p-value that rate k1/t1 equals rate k2/t2 (exposures in any one unit)."""
    if min(k1, k2) < 0 or t1 <= 0 or t2 <= 0:
        raise ValueError("counts must be >= 0 and exposures > 0")
    n = k1 + k2
    if n == 0:
        return 1.0
    p = t1 / (t1 + t2)
    if n > EXACT_MAX_N and min(n * p, n * (1 - p)) >= NORMAL_MIN_EXPECTED:
        z = (k1 - n * p) / math.sqrt(n * p * (1 - p))
        return math.erfc(abs(z) / math.sqrt(2))
    if p > 0.5:  # the two-sided p-value is symmetric: work on the side with the small mean
        k1, p = k2, 1 - p
    mean = n * p
    top = min(n, int(mean + 40 * math.sqrt(mean) + 50))
    observed = _log_pmf(k1, n, p)
    # The 1e-9 slack keeps outcomes tied with the observed one (symmetric at p=0.5).
    total = sum(
        math.exp(lp) for i in range(top + 1) if (lp := _log_pmf(i, n, p)) <= observed + 1e-9
    )
    return min(1.0, total)


def proportions_are_testable(x1: int, n1: int, x2: int, n2: int) -> bool:
    """True when every pooled expected cell is large enough for ``two_proportion_test``."""
    pooled = (x1 + x2) / (n1 + n2)
    cells = (n1 * pooled, n1 * (1 - pooled), n2 * pooled, n2 * (1 - pooled))
    return min(cells) >= PROPORTION_MIN_EXPECTED


def two_proportion_test(x1: int, n1: int, x2: int, n2: int) -> float:
    """Two-sided p-value that x1/n1 and x2/n2 are the same proportion."""
    if n1 <= 0 or n2 <= 0 or not (0 <= x1 <= n1 and 0 <= x2 <= n2):
        raise ValueError("need 0 <= x <= n and n > 0")
    pooled = (x1 + x2) / (n1 + n2)
    se = math.sqrt(pooled * (1 - pooled) * (1 / n1 + 1 / n2))
    if se == 0:
        return 1.0
    return math.erfc(abs(x1 / n1 - x2 / n2) / se / math.sqrt(2))
