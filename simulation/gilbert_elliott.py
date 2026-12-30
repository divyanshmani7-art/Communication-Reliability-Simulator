"""Gilbert-Elliott Two-State Markov Burst-Error Channel Model.

Mathematical Model (CRS Specification Section 23):
- States: 'G' (Good) and 'B' (Bad).
- Transition probabilities:
    alpha = P(G -> B)  (good-to-bad transition probability)
    beta  = P(B -> G)  (bad-to-good transition probability)
- Bit error probabilities:
    p_good = P(bit flip | state == G)
    p_bad  = P(bit flip | state == B)
- Stationary distribution (when alpha + beta > 0):
    pi_B = alpha / (alpha + beta)
    pi_G = beta / (alpha + beta)
    Theoretical average BER = pi_G * p_good + pi_B * p_bad
- Degenerate transition configurations handled explicitly:
    * alpha == 0 and beta == 0: chain stays permanently in initial state (non-ergodic).
    * alpha == 0 and beta > 0: 'G' is absorbing (pi_G = 1, pi_B = 0).
    * alpha > 0 and beta == 0: 'B' is absorbing (pi_G = 0, pi_B = 1).
- Documented execution conventions:
    * `initial_state`: 'G' (default), 'B', or 'stationary' (samples initial state
      from stationary distribution if ergodic, else 'G').
    * `transition_before_emit=True` (default): for each bit, advance Markov state
      first, then flip bit with the new state's error probability.
    * `persist_state=True` (default): channel retains its ending state between
      consecutive `transmit()` calls until `reset()` is invoked.
- Statistical warning: consecutive bits and frames under persistent state are
  correlated; independent Bernoulli confidence formulas should NOT be applied
  directly without independent replicate runs.
"""

from __future__ import annotations

import random
from typing import Any, Dict, List, Optional

from core.models import ChannelResult
from core.validation import validate_binary_string, validate_probability


class GilbertElliottChannel:
    """Two-state Markov burst-error channel with explicit state tracking."""

    def __init__(
        self,
        alpha: float = 0.05,
        beta: float = 0.30,
        p_good: float = 0.001,
        p_bad: float = 0.25,
        *,
        initial_state: str = "G",
        transition_before_emit: bool = True,
        persist_state: bool = True,
        seed: Optional[int] = None,
    ):
        self.alpha = validate_probability(alpha, "alpha")
        self.beta = validate_probability(beta, "beta")
        self.p_good = validate_probability(p_good, "p_good")
        self.p_bad = validate_probability(p_bad, "p_bad")

        init_norm = initial_state.strip()
        if init_norm.upper() in ("G", "GOOD"):
            self.initial_state_policy = "G"
        elif init_norm.upper() in ("B", "BAD"):
            self.initial_state_policy = "B"
        elif init_norm.lower() == "stationary":
            self.initial_state_policy = "stationary"
        else:
            raise ValueError(
                f"initial_state must be 'G', 'B', or 'stationary'; got '{initial_state}'."
            )

        self.transition_before_emit = bool(transition_before_emit)
        self.persist_state = bool(persist_state)
        self.seed = seed
        self._rng = random.Random(seed)
        self._current_state = self._resolve_initial_state(self._rng)
        self._good_bit_count = 0
        self._bad_bit_count = 0
        self._total_flips = 0

    @property
    def name(self) -> str:
        return (
            f"Gilbert-Elliott (alpha={self.alpha}, beta={self.beta}, "
            f"p_G={self.p_good}, p_B={self.p_bad})"
        )

    @property
    def current_state(self) -> str:
        return self._current_state

    @property
    def is_ergodic(self) -> bool:
        return (self.alpha > 0.0 and self.beta > 0.0) and not (
            self.alpha == 1.0 and self.beta == 1.0
        )

    @property
    def stationary_bad_prob(self) -> Optional[float]:
        """Stationary probability of Bad state pi_B = alpha / (alpha + beta), or None if alpha=beta=0."""
        denom = self.alpha + self.beta
        if denom == 0.0:
            return None
        return self.alpha / denom

    @property
    def stationary_good_prob(self) -> Optional[float]:
        pi_b = self.stationary_bad_prob
        return None if pi_b is None else (1.0 - pi_b)

    @property
    def theoretical_average_ber(self) -> Optional[float]:
        """Stationary expected BER = pi_G * p_good + pi_B * p_bad, or None if non-unique."""
        pi_b = self.stationary_bad_prob
        if pi_b is None:
            return None
        pi_g = 1.0 - pi_b
        return (pi_g * self.p_good) + (pi_b * self.p_bad)

    def _resolve_initial_state(self, rng: random.Random) -> str:
        if self.initial_state_policy in ("G", "B"):
            return self.initial_state_policy
        pi_b = self.stationary_bad_prob
        if pi_b is None:
            return "G"
        return "B" if rng.random() < pi_b else "G"

    def reset(self, state: Optional[str] = None, seed: Optional[int] = None) -> None:
        """Reset channel state, occupancy counters, and optional RNG seed."""
        if seed is not None:
            self.seed = seed
            self._rng = random.Random(seed)
        if state is not None:
            s = state.strip().upper()
            if s not in ("G", "B"):
                raise ValueError(f"Explicit reset state must be 'G' or 'B', got '{state}'.")
            self._current_state = s
        else:
            self._current_state = self._resolve_initial_state(self._rng)
        self._good_bit_count = 0
        self._bad_bit_count = 0
        self._total_flips = 0

    def _step_state(self, state: str, rng: random.Random) -> str:
        if state == "G":
            return "B" if rng.random() < self.alpha else "G"
        return "G" if rng.random() < self.beta else "B"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        """Transmit an encoded frame through the two-state Markov channel."""
        validate_binary_string(frame, allow_empty=False, field_name="frame")
        gen = rng if rng is not None else self._rng

        state = self._current_state if self.persist_state else self._resolve_initial_state(gen)
        out_chars = list(frame)
        flipped: List[int] = []
        state_trace: List[str] = []

        for i, ch in enumerate(out_chars):
            if self.transition_before_emit:
                state = self._step_state(state, gen)

            state_trace.append(state)
            if state == "G":
                self._good_bit_count += 1
                err_p = self.p_good
            else:
                self._bad_bit_count += 1
                err_p = self.p_bad

            if err_p > 0.0 and (err_p == 1.0 or gen.random() < err_p):
                out_chars[i] = "1" if ch == "0" else "0"
                flipped.append(i)
                self._total_flips += 1

            if not self.transition_before_emit:
                state = self._step_state(state, gen)

        if self.persist_state:
            self._current_state = state

        bad_in_frame = state_trace.count("B")
        return ChannelResult(
            received_bits="".join(out_chars),
            erased=False,
            effective_corruption_positions=tuple(flipped),
            channel_name="gilbert_elliott",
            channel_config=(
                ("alpha", self.alpha),
                ("beta", self.beta),
                ("initial_state", self.initial_state_policy),
                ("p_bad", self.p_bad),
                ("p_good", self.p_good),
                ("persist_state", self.persist_state),
                ("transition_before_emit", self.transition_before_emit),
            ),
            channel_state_trace=tuple(state_trace),
            error_cause="Time-correlated burst fading / interference modeled by a two-state Markov chain (Gilbert-Elliott).",
            error_mechanism=(
                f"Traversed {len(frame)} bits ({len(frame) - bad_in_frame} in Good state, "
                f"{bad_in_frame} in Bad state); flipped {len(flipped)} bit(s)."
            ),
            seed_used=self.seed if rng is None else None,
        )

    def occupancy_report(self) -> Dict[str, Any]:
        """Compare observed state occupancy and BER against theoretical stationary values."""
        total_bits = self._good_bit_count + self._bad_bit_count
        obs_bad = (self._bad_bit_count / total_bits) if total_bits > 0 else None
        obs_good = (self._good_bit_count / total_bits) if total_bits > 0 else None
        obs_ber = (self._total_flips / total_bits) if total_bits > 0 else None
        return {
            "total_bits_observed": total_bits,
            "good_bits": self._good_bit_count,
            "bad_bits": self._bad_bit_count,
            "total_flips": self._total_flips,
            "observed_good_fraction": obs_good,
            "observed_bad_fraction": obs_bad,
            "observed_ber": obs_ber,
            "theoretical_good_prob": self.stationary_good_prob,
            "theoretical_bad_prob": self.stationary_bad_prob,
            "theoretical_average_ber": self.theoretical_average_ber,
            "is_ergodic": self.is_ergodic,
            "current_state": self._current_state,
            "transition_before_emit": self.transition_before_emit,
            "persist_state": self.persist_state,
        }
