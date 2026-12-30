"""Binary Symmetric Channel (BSC) Stochastic Model.

Mathematical Model (CRS Specification Section 23):
- Every transmitted bit is independently flipped with crossover probability p,
  where 0 <= p <= 1.
- For an n-bit encoded frame, the number of bit errors X follows Binomial(n, p):
    P(X = k) = C(n, k) * p^k * (1 - p)^(n - k)
    E[X] = n * p
    P(X = 0) = (1 - p)^n
    P(X >= 1) = 1 - (1 - p)^n
- Exact boundary behavior:
    * p = 0.0 -> zero bits flipped (identical to clean channel).
    * p = 1.0 -> every bit flipped deterministically.
- Uses an isolated `random.Random` instance; never mutates global random state.
"""

from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Optional

from core.models import ChannelResult
from core.validation import validate_binary_string, validate_positive_int, validate_probability


class BinarySymmetricChannel:
    """Memoryless Binary Symmetric Channel (BSC) with reproducible RNG."""

    def __init__(self, p: float, seed: Optional[int] = None):
        self.p = validate_probability(p, "p")
        self.seed = seed
        self._rng = random.Random(seed)

    @property
    def name(self) -> str:
        return f"Binary Symmetric Channel (p={self.p})"

    def reset(self, seed: Optional[int] = None) -> None:
        """Reset channel RNG to an explicit seed (or original seed if omitted)."""
        use_seed = self.seed if seed is None else seed
        self.seed = use_seed
        self._rng = random.Random(use_seed)

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        """Transmit an encoded bitstring across the BSC and return `ChannelResult`."""
        validate_binary_string(frame, allow_empty=False, field_name="frame")
        gen = rng if rng is not None else self._rng

        flipped: List[int] = []
        out_chars = list(frame)

        if self.p == 0.0:
            pass
        elif self.p == 1.0:
            for i, ch in enumerate(out_chars):
                out_chars[i] = "1" if ch == "0" else "0"
                flipped.append(i)
        else:
            for i, ch in enumerate(out_chars):
                if gen.random() < self.p:
                    out_chars[i] = "1" if ch == "0" else "0"
                    flipped.append(i)

        return ChannelResult(
            received_bits="".join(out_chars),
            erased=False,
            effective_corruption_positions=tuple(flipped),
            channel_name="bsc",
            channel_config=(("p", self.p),),
            error_cause="Independent memoryless bit-inversion noise (Binary Symmetric Channel).",
            error_mechanism=(
                f"Independently sampled each of {len(frame)} bits with flip probability p={self.p}; "
                f"flipped {len(flipped)} bit(s)."
            ),
            seed_used=self.seed if rng is None else None,
        )

    @staticmethod
    def binomial_pmf(n: int, k: int, p: float) -> float:
        """Exact theoretical P(X = k) for Binomial(n, p)."""
        validate_positive_int(n, "n", min_val=0)
        validate_probability(p, "p")
        if k < 0 or k > n:
            return 0.0
        if p == 0.0:
            return 1.0 if k == 0 else 0.0
        if p == 1.0:
            return 1.0 if k == n else 0.0
        return math.comb(n, k) * (p ** k) * ((1.0 - p) ** (n - k))

    @staticmethod
    def expected_errors(n: int, p: float) -> float:
        """Exact expected error count E[X] = n * p."""
        validate_positive_int(n, "n", min_val=0)
        validate_probability(p, "p")
        return n * p

    @staticmethod
    def prob_no_corruption(n: int, p: float) -> float:
        """Exact probability of zero bit flips P(X = 0) = (1 - p)^n."""
        validate_positive_int(n, "n", min_val=0)
        validate_probability(p, "p")
        if p == 0.0:
            return 1.0
        if p == 1.0:
            return 1.0 if n == 0 else 0.0
        return (1.0 - p) ** n

    def theoretical_summary(self, frame_length: int) -> Dict[str, Any]:
        """Return closed-form BSC metrics for a given frame length."""
        p0 = self.prob_no_corruption(frame_length, self.p)
        return {
            "channel": "bsc",
            "p": self.p,
            "frame_length": frame_length,
            "expected_errors": self.expected_errors(frame_length, self.p),
            "prob_clean_frame": p0,
            "prob_corrupted_frame": 1.0 - p0,
        }
