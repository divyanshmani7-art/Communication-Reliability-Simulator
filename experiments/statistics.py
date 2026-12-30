"""Statistical Methodology Module for CRS Experiments.

Implements CRS Specification Section 34:
- Counts, proportions, means, medians, sample standard deviations, quantiles.
- Wilson score confidence intervals for independent Bernoulli proportions.
- Exact one-sided 95% upper confidence bound for 0 observed failures in N
  independent Bernoulli trials: `1 - (1 - confidence)**(1 / N)`.
  (Explicitly noting that 0 observed failures never proves 0 failure probability.)
- Independent replicate summary for correlated channel observations (such as
  persistent Gilbert-Elliott runs) where Bernoulli trial independence fails.
- Zero-denominator ratios return `None` rather than fabricated zeros.
"""

from __future__ import annotations

import math
import statistics
from typing import Any, Dict, Optional, Sequence

_Z_SCORES = {
    0.90: 1.6448536269514722,
    0.95: 1.959963984540054,
    0.99: 2.5758293035489004,
}


def _get_z(confidence: float) -> float:
    if confidence in _Z_SCORES:
        return _Z_SCORES[confidence]
    # Inverse standard normal approximation via math.erfinv is not in stdlib;
    # support standard confidence levels cleanly or raise clear ValueError.
    raise ValueError(
        f"Unsupported confidence level {confidence}. Supported: {sorted(_Z_SCORES.keys())}."
    )


def wilson_confidence_interval(
    successes: int,
    total: int,
    confidence: float = 0.95,
) -> Dict[str, Optional[float]]:
    """Compute Wilson score confidence interval for independent Bernoulli trials.

    Returns proportions in [0.0, 1.0], or `None` values when `total == 0`.
    """
    if total < 0 or successes < 0 or successes > total:
        raise ValueError(f"Invalid counts: successes={successes}, total={total}.")
    if total == 0:
        return {
            "proportion": None,
            "lower": None,
            "upper": None,
            "confidence": confidence,
            "sample_size": 0,
            "valid": False,
        }

    z = _get_z(confidence)
    p_hat = successes / total
    z2 = z * z
    denom = 1.0 + (z2 / total)
    center = (p_hat + (z2 / (2.0 * total))) / denom
    half_width = (z / denom) * math.sqrt(
        (p_hat * (1.0 - p_hat) / total) + (z2 / (4.0 * total * total))
    )
    lower = max(0.0, center - half_width)
    upper = min(1.0, center + half_width)
    return {
        "proportion": p_hat,
        "center": center,
        "lower": lower,
        "upper": upper,
        "confidence": confidence,
        "sample_size": total,
        "valid": True,
    }


def exact_zero_failure_upper_bound(
    total_trials: int,
    confidence: float = 0.95,
) -> Optional[float]:
    """Exact one-sided upper confidence bound when 0 failures occur in N independent trials.

    Formula: p_upper = 1 - (1 - confidence)^(1 / N).
    For 95% confidence: 1 - 0.05^(1 / N).
    Observing 0 failures NEVER proves zero failure probability.
    """
    if total_trials < 0:
        raise ValueError(f"total_trials must be >= 0, got {total_trials}.")
    if total_trials == 0:
        return None
    alpha = 1.0 - confidence
    if alpha <= 0.0 or alpha >= 1.0:
        raise ValueError(f"confidence must be in (0, 1), got {confidence}.")
    return 1.0 - (alpha ** (1.0 / total_trials))


def quantile(values: Sequence[float], q: float) -> Optional[float]:
    """Linear-interpolated empirical quantile for q in [0, 1]."""
    if not values:
        return None
    if q < 0.0 or q > 1.0:
        raise ValueError(f"Quantile q must be in [0, 1], got {q}.")
    s = sorted(float(v) for v in values)
    if len(s) == 1:
        return s[0]
    pos = q * (len(s) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return s[lo]
    frac = pos - lo
    return s[lo] + frac * (s[hi] - s[lo])


def descriptive_stats(values: Sequence[float]) -> Dict[str, Optional[float]]:
    """Compute count, mean, median, sample std, min, max, and key quantiles."""
    n = len(values)
    if n == 0:
        return {
            "count": 0,
            "mean": None,
            "median": None,
            "std": None,
            "min": None,
            "max": None,
            "p05": None,
            "p25": None,
            "p75": None,
            "p95": None,
        }
    vals = [float(v) for v in values]
    return {
        "count": n,
        "mean": statistics.fmean(vals),
        "median": statistics.median(vals),
        "std": statistics.stdev(vals) if n >= 2 else 0.0,
        "min": min(vals),
        "max": max(vals),
        "p05": quantile(vals, 0.05),
        "p25": quantile(vals, 0.25),
        "p75": quantile(vals, 0.75),
        "p95": quantile(vals, 0.95),
    }


def replicate_summary(
    replicate_values: Sequence[float],
    confidence: float = 0.95,
) -> Dict[str, Any]:
    """Summarize independent replicate runs (appropriate for correlated Markov channels)."""
    stats = descriptive_stats(replicate_values)
    n = int(stats["count"] or 0)
    if n < 2 or stats["mean"] is None or stats["std"] is None:
        return {
            **stats,
            "ci_lower": None,
            "ci_upper": None,
            "confidence": confidence,
            "method": "independent_replicates_insufficient_n",
        }
    z = _get_z(confidence)
    se = stats["std"] / math.sqrt(n)
    half = z * se
    return {
        **stats,
        "ci_lower": stats["mean"] - half,
        "ci_upper": stats["mean"] + half,
        "confidence": confidence,
        "method": "independent_replicates_normal_approx",
    }
