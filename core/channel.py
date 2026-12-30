"""Unified Communication Channel Layer for CRS.

Provides:
- Typed `ChannelModel` interface returning `ChannelResult` across ALL 10
  required channel models (Section 23):
    1. CleanChannel
    2. ManualChannel
    3. SingleBitChannel
    4. FixedCountChannel
    5. DenseBurstChannel
    6. StochasticBurstChannel
    7. MultipleBurstChannel
    8. BinarySymmetricChannel
    9. GilbertElliottChannel
    10. FrameErasureChannel
- `create_channel(channel_type, **params)` factory.
- Backward-compatible `TransmissionChannel` and `ChannelTransmissionResult`
  for legacy callers.
"""

from __future__ import annotations

import random
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from core.models import ChannelResult
from core.validation import validate_binary_string, validate_positive_int, validate_probability
from simulation.binary_symmetric import BinarySymmetricChannel
from simulation.error_generator import (
    burst_error,
    clean_transmission,
    consecutive_burst_error,
    manual_error,
    multiple_bit_error,
    multiple_burst_error,
    single_bit_error,
)
from simulation.gilbert_elliott import GilbertElliottChannel


class ChannelModel(ABC):
    """Abstract interface for all CRS communication channels."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable channel description."""

    @abstractmethod
    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        """Apply channel corruption or erasure to an encoded bitstring."""


class CleanChannel(ChannelModel):
    """Ideal channel that transmits frames with zero bit flips."""

    @property
    def name(self) -> str:
        return "Clean Channel"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        validate_binary_string(frame, allow_empty=False, field_name="frame")
        return ChannelResult(
            received_bits=frame,
            erased=False,
            effective_corruption_positions=(),
            channel_name="clean",
            channel_config=(),
            error_cause="Ideal noiseless channel (0 bit inversions).",
            error_mechanism="Transparent transmission; encoded frame delivered intact.",
        )


class ManualChannel(ChannelModel):
    """Deterministic fault injection at explicitly selected zero-based bit indices."""

    def __init__(self, positions: Sequence[int], allow_duplicates: bool = False):
        self.positions = tuple(int(p) for p in positions)
        self.allow_duplicates = bool(allow_duplicates)

    @property
    def name(self) -> str:
        return f"Manual Corruption ({list(self.positions)})"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        corrupted, flipped = manual_error(
            frame,
            positions=self.positions,
            return_indices=True,
            strict=not self.allow_duplicates,
        )
        return ChannelResult(
            received_bits=corrupted,
            erased=False,
            effective_corruption_positions=tuple(flipped),
            channel_name="manual",
            channel_config=(("positions", self.positions),),
            error_cause="Deterministic user-specified bit-flip fault injection.",
            error_mechanism=f"Inverted {len(flipped)} explicit bit position(s): {flipped}.",
        )


class SingleBitChannel(ChannelModel):
    """Selects exactly 1 uniformly random position in the encoded frame."""

    def __init__(self, seed: Optional[int] = None):
        self.seed = seed
        self._rng = random.Random(seed)

    @property
    def name(self) -> str:
        return "Single-Bit Corruption Channel"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        gen = rng if rng is not None else self._rng
        corrupted, flipped = single_bit_error(frame, return_indices=True, rng=gen)
        return ChannelResult(
            received_bits=corrupted,
            erased=False,
            effective_corruption_positions=tuple(flipped),
            channel_name="single",
            channel_config=(("count", 1),),
            error_cause="Isolated single-bit inversion (e.g., localized noise transient).",
            error_mechanism=f"Inverted 1 bit at index {flipped[0]}.",
            seed_used=self.seed if rng is None else None,
        )


class FixedCountChannel(ChannelModel):
    """Selects exactly `count` distinct positions without replacement; rejects impossible counts."""

    def __init__(self, count: int, seed: Optional[int] = None):
        self.count = validate_positive_int(count, "count", min_val=0)
        self.seed = seed
        self._rng = random.Random(seed)

    @property
    def name(self) -> str:
        return f"Fixed-Count Corruption (k={self.count})"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        gen = rng if rng is not None else self._rng
        corrupted, flipped = multiple_bit_error(
            frame, number_of_errors=self.count, return_indices=True, rng=gen, strict=True
        )
        return ChannelResult(
            received_bits=corrupted,
            erased=False,
            effective_corruption_positions=tuple(flipped),
            channel_name="fixed_count",
            channel_config=(("count", self.count),),
            error_cause="Fixed-weight scattered corruption without replacement.",
            error_mechanism=f"Inverted exactly {len(flipped)} distinct bit(s) at indices {flipped}.",
            seed_used=self.seed if rng is None else None,
        )


class DenseBurstChannel(ChannelModel):
    """Flips 100% of bits across a contiguous span of length `burst_length`."""

    def __init__(
        self,
        burst_length: int,
        start_position: Optional[int] = None,
        seed: Optional[int] = None,
    ):
        self.burst_length = validate_positive_int(burst_length, "burst_length", min_val=1)
        self.start_position = start_position
        self.seed = seed
        self._rng = random.Random(seed)

    @property
    def name(self) -> str:
        return f"Dense Burst Channel (L={self.burst_length})"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        gen = rng if rng is not None else self._rng
        corrupted, flipped = consecutive_burst_error(
            frame,
            burst_length=self.burst_length,
            start_position=self.start_position,
            return_indices=True,
            rng=gen,
            strict=True,
        )
        return ChannelResult(
            received_bits=corrupted,
            erased=False,
            effective_corruption_positions=tuple(flipped),
            channel_name="dense_burst",
            channel_config=(("burst_length", self.burst_length),),
            error_cause="Contiguous sustained interference inverting every bit in span.",
            error_mechanism=f"Dense burst flipped all {len(flipped)} contiguous bit(s) at {flipped}.",
            seed_used=self.seed if rng is None else None,
        )


class StochasticBurstChannel(ChannelModel):
    """Flips first & last bits of a contiguous span and interior bits with `interior_prob`."""

    def __init__(
        self,
        burst_length: int,
        interior_prob: float = 0.5,
        start_position: Optional[int] = None,
        seed: Optional[int] = None,
    ):
        self.burst_length = validate_positive_int(burst_length, "burst_length", min_val=1)
        self.interior_prob = validate_probability(interior_prob, "interior_prob")
        self.start_position = start_position
        self.seed = seed
        self._rng = random.Random(seed)

    @property
    def name(self) -> str:
        return f"Stochastic Burst Channel (L={self.burst_length}, p_int={self.interior_prob})"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        gen = rng if rng is not None else self._rng
        corrupted, flipped = burst_error(
            frame,
            burst_length=self.burst_length,
            mode="textbook",
            interior_prob=self.interior_prob,
            start_position=self.start_position,
            return_indices=True,
            rng=gen,
            strict=True,
        )
        return ChannelResult(
            received_bits=corrupted,
            erased=False,
            effective_corruption_positions=tuple(flipped),
            channel_name="stochastic_burst",
            channel_config=(
                ("burst_length", self.burst_length),
                ("interior_prob", self.interior_prob),
            ),
            error_cause="Impulse transient burst with corrupted span endpoints and stochastic interior.",
            error_mechanism=(
                f"Span length {self.burst_length} (p_interior={self.interior_prob}); "
                f"flipped {len(flipped)} bit(s) at {flipped}."
            ),
            seed_used=self.seed if rng is None else None,
        )


class MultipleBurstChannel(ChannelModel):
    """Generates multiple burst regions with explicit overlap policy and effective mask reporting."""

    def __init__(
        self,
        num_bursts: int = 2,
        burst_length: int = 3,
        allow_overlap: bool = False,
        interior_prob: float = 0.5,
        dense: bool = False,
        seed: Optional[int] = None,
    ):
        self.num_bursts = validate_positive_int(num_bursts, "num_bursts", min_val=1)
        self.burst_length = validate_positive_int(burst_length, "burst_length", min_val=1)
        self.allow_overlap = bool(allow_overlap)
        self.interior_prob = validate_probability(interior_prob, "interior_prob")
        self.dense = bool(dense)
        self.seed = seed
        self._rng = random.Random(seed)

    @property
    def name(self) -> str:
        return f"Multiple Burst Channel ({self.num_bursts}x{self.burst_length})"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        gen = rng if rng is not None else self._rng
        corrupted, flipped = multiple_burst_error(
            frame,
            num_bursts=self.num_bursts,
            burst_length=self.burst_length,
            allow_overlap=self.allow_overlap,
            interior_prob=self.interior_prob,
            dense=self.dense,
            return_indices=True,
            rng=gen,
            strict=True,
        )
        return ChannelResult(
            received_bits=corrupted,
            erased=False,
            effective_corruption_positions=tuple(flipped),
            channel_name="multiple_burst",
            channel_config=(
                ("allow_overlap", self.allow_overlap),
                ("burst_length", self.burst_length),
                ("dense", self.dense),
                ("interior_prob", self.interior_prob),
                ("num_bursts", self.num_bursts),
            ),
            error_cause="Multiple intermittent burst interference episodes.",
            error_mechanism=(
                f"{self.num_bursts} burst(s) of span {self.burst_length} "
                f"(overlap={'allowed' if self.allow_overlap else 'disjoint'}); "
                f"effective changed bits ({len(flipped)}): {flipped}."
            ),
            seed_used=self.seed if rng is None else None,
        )


class FrameErasureChannel(ChannelModel):
    """Models complete frame loss (erasure) with probability `erasure_prob`.

    Optional inner `bit_channel` applies bit-level corruption when the frame is
    NOT erased. Erasure is represented explicitly (`erased=True, received_bits=None`),
    never as an empty valid payload.
    """

    def __init__(
        self,
        erasure_prob: float = 0.1,
        bit_channel: Optional[Any] = None,
        seed: Optional[int] = None,
    ):
        self.erasure_prob = validate_probability(erasure_prob, "erasure_prob")
        self.bit_channel = bit_channel
        self.seed = seed
        self._rng = random.Random(seed)

    @property
    def name(self) -> str:
        return f"Frame Erasure Channel (p_loss={self.erasure_prob})"

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        validate_binary_string(frame, allow_empty=False, field_name="frame")
        gen = rng if rng is not None else self._rng

        erased = (self.erasure_prob == 1.0) or (
            self.erasure_prob > 0.0 and gen.random() < self.erasure_prob
        )
        if erased:
            return ChannelResult(
                received_bits=None,
                erased=True,
                effective_corruption_positions=(),
                channel_name="erasure",
                channel_config=(("erasure_prob", self.erasure_prob),),
                error_cause="Complete frame erasure (buffer drop, deep fade, or synchronization loss).",
                error_mechanism=f"Frame dropped completely (erasure_prob={self.erasure_prob}).",
                seed_used=self.seed if rng is None else None,
            )

        if self.bit_channel is not None:
            return self.bit_channel.transmit(frame, rng=gen)

        return ChannelResult(
            received_bits=frame,
            erased=False,
            effective_corruption_positions=(),
            channel_name="erasure",
            channel_config=(("erasure_prob", self.erasure_prob),),
            error_cause="Frame survived erasure channel without drop.",
            error_mechanism=f"No erasure occurred (erasure_prob={self.erasure_prob}).",
            seed_used=self.seed if rng is None else None,
        )


def create_channel(channel_type: str, **params: Any) -> Any:
    """Factory creating any CRS channel model from its identifier and parameters."""
    norm = channel_type.strip().lower().replace("-", "_")
    seed = params.get("seed")

    if norm in ("clean", "none", "ideal"):
        return CleanChannel()
    if norm == "manual":
        return ManualChannel(
            positions=params.get("positions", []),
            allow_duplicates=bool(params.get("allow_duplicates", False)),
        )
    if norm in ("single", "single_bit"):
        return SingleBitChannel(seed=seed)
    if norm in ("fixed_count", "multiple", "multi"):
        return FixedCountChannel(count=int(params.get("count", params.get("error_amount", 2))), seed=seed)
    if norm in ("dense_burst", "consecutive_burst", "consecutive"):
        return DenseBurstChannel(
            burst_length=int(params.get("burst_length", params.get("error_amount", 4))),
            start_position=params.get("start_position"),
            seed=seed,
        )
    if norm in ("stochastic_burst", "burst", "textbook_burst"):
        return StochasticBurstChannel(
            burst_length=int(params.get("burst_length", params.get("error_amount", 4))),
            interior_prob=float(params.get("interior_prob", 0.5)),
            start_position=params.get("start_position"),
            seed=seed,
        )
    if norm in ("multiple_burst", "multi_burst"):
        return MultipleBurstChannel(
            num_bursts=int(params.get("num_bursts", 2)),
            burst_length=int(params.get("burst_length", 3)),
            allow_overlap=bool(params.get("allow_overlap", False)),
            interior_prob=float(params.get("interior_prob", 0.5)),
            dense=bool(params.get("dense", False)),
            seed=seed,
        )
    if norm in ("bsc", "binary_symmetric"):
        return BinarySymmetricChannel(p=float(params.get("p", params.get("ber", 0.01))), seed=seed)
    if norm in ("gilbert_elliott", "ge", "markov"):
        return GilbertElliottChannel(
            alpha=float(params.get("alpha", 0.05)),
            beta=float(params.get("beta", 0.30)),
            p_good=float(params.get("p_good", 0.001)),
            p_bad=float(params.get("p_bad", 0.25)),
            initial_state=str(params.get("initial_state", "G")),
            transition_before_emit=bool(params.get("transition_before_emit", True)),
            persist_state=bool(params.get("persist_state", True)),
            seed=seed,
        )
    if norm in ("erasure", "frame_erasure"):
        return FrameErasureChannel(
            erasure_prob=float(params.get("erasure_prob", 0.1)),
            bit_channel=params.get("bit_channel"),
            seed=seed,
        )
    raise ValueError(f"Unsupported channel type: '{channel_type}'.")


# ======================================================================
# BACKWARD-COMPATIBLE LEGACY CHANNEL INTERFACE
# ======================================================================


@dataclass
class ChannelTransmissionResult:
    """Backward-compatible channel result container used by legacy callers."""

    original_frame: str
    corrupted_frame: str
    flipped_indices: List[int]
    errors_injected: int
    error_type: str
    error_cause: str
    error_mechanism: str


class TransmissionChannel:
    """Backward-compatible transmission channel facade."""

    def __init__(self, name: str = "Unreliable Physical Channel"):
        self.name = name

    def transmit(
        self,
        frame: str,
        error_type: str = "single",
        error_amount: Union[int, float, List[int], Dict[str, Any]] = 1,
        forced_indices: Optional[List[int]] = None,
        rng: Optional[random.Random] = None,
    ) -> ChannelTransmissionResult:
        err_type = error_type.lower().strip()
        flipped_indices: List[int] = []

        if forced_indices is not None:
            corrupted_frame, flipped_indices = manual_error(
                frame, positions=forced_indices, return_indices=True
            )
        elif err_type in ("clean", "none", "0"):
            corrupted_frame, flipped_indices = clean_transmission(frame, return_indices=True)
        elif err_type == "single":
            corrupted_frame, flipped_indices = single_bit_error(frame, return_indices=True, rng=rng)
        elif err_type in ("multiple", "fixed_count"):
            count = int(error_amount) if isinstance(error_amount, (int, float)) else 2
            corrupted_frame, flipped_indices = multiple_bit_error(
                frame, number_of_errors=count, return_indices=True, rng=rng
            )
        elif err_type in ("burst", "stochastic_burst"):
            span = int(error_amount) if isinstance(error_amount, (int, float)) else 4
            corrupted_frame, flipped_indices = burst_error(
                frame, burst_length=span, mode="textbook", return_indices=True, rng=rng
            )
        elif err_type in ("consecutive_burst", "consecutive", "dense_burst"):
            span = int(error_amount) if isinstance(error_amount, (int, float)) else 4
            corrupted_frame, flipped_indices = consecutive_burst_error(
                frame, burst_length=span, return_indices=True, rng=rng
            )
        elif err_type in ("multiple_burst", "multi_burst"):
            if isinstance(error_amount, dict):
                num_b = int(error_amount.get("num_bursts", 2))
                b_len = int(error_amount.get("burst_length", 3))
            elif isinstance(error_amount, (list, tuple)) and len(error_amount) >= 2:
                num_b = int(error_amount[0])
                b_len = int(error_amount[1])
            else:
                num_b = 2
                b_len = int(error_amount) if isinstance(error_amount, (int, float)) else 3
            corrupted_frame, flipped_indices = multiple_burst_error(
                frame, num_bursts=num_b, burst_length=b_len, return_indices=True, rng=rng
            )
        elif err_type == "manual":
            if isinstance(error_amount, list):
                positions = error_amount
            elif isinstance(error_amount, int):
                positions = [error_amount]
            else:
                positions = [
                    int(p.strip()) for p in str(error_amount).split(",") if p.strip().isdigit()
                ]
            corrupted_frame, flipped_indices = manual_error(
                frame, positions=positions, return_indices=True
            )
        elif err_type == "bsc":
            p = float(error_amount) if isinstance(error_amount, (int, float)) else 0.05
            res = BinarySymmetricChannel(p=p).transmit(frame, rng=rng)
            corrupted_frame = res.received_bits or frame
            flipped_indices = list(res.effective_corruption_positions)
        elif err_type == "gilbert_elliott":
            params = error_amount if isinstance(error_amount, dict) else {}
            res = GilbertElliottChannel(**params).transmit(frame, rng=rng)
            corrupted_frame = res.received_bits or frame
            flipped_indices = list(res.effective_corruption_positions)
        else:
            raise ValueError(f"Unsupported error type '{error_type}'.")

        cause, mechanism = self._describe_physical_cause(err_type, len(flipped_indices), flipped_indices)
        return ChannelTransmissionResult(
            original_frame=frame,
            corrupted_frame=corrupted_frame,
            flipped_indices=flipped_indices,
            errors_injected=len(flipped_indices),
            error_type=err_type,
            error_cause=cause,
            error_mechanism=mechanism,
        )

    @staticmethod
    def _describe_physical_cause(
        error_type: str,
        errors_injected: int,
        flipped_indices: List[int],
    ) -> Tuple[str, str]:
        if error_type in ("clean", "none", "0") or errors_injected == 0:
            return (
                "Ideal transmission environment with 0 injected bit inversions.",
                "Transparent channel transmission without bit alteration.",
            )
        if error_type == "single":
            pos_str = str(flipped_indices[0]) if flipped_indices else "random"
            return (
                "Isolated bit inversion modeled as localized noise transient.",
                f"Inverted 1 bit at frame position {pos_str}.",
            )
        if error_type in ("multiple", "fixed_count"):
            return (
                "Scattered multi-bit corruption across distinct frame indices.",
                f"Inverted {errors_injected} distinct bit(s) at indices: {flipped_indices}.",
            )
        if error_type in ("burst", "stochastic_burst"):
            return (
                "Transient impulse burst with corrupted endpoints and stochastic interior.",
                f"Corrupted {errors_injected} bit(s) within burst span at indices: {flipped_indices}.",
            )
        if error_type in ("consecutive_burst", "consecutive", "dense_burst"):
            return (
                "Sustained contiguous interference inverting every bit in span.",
                f"Inverted 100% of {errors_injected} contiguous bit(s) at indices: {flipped_indices}.",
            )
        if error_type in ("multiple_burst", "multi_burst"):
            return (
                "Multiple intermittent burst interference episodes.",
                f"Introduced {errors_injected} effective bit flip(s) at indices: {flipped_indices}.",
            )
        if error_type == "bsc":
            return (
                "Memoryless independent bit-inversion channel (BSC).",
                f"Independently sampled bit flips; inverted {errors_injected} bit(s): {flipped_indices}.",
            )
        if error_type == "gilbert_elliott":
            return (
                "Two-state Markov burst-error channel (Gilbert-Elliott).",
                f"Correlated Good/Bad state transitions inverted {errors_injected} bit(s): {flipped_indices}.",
            )
        return (
            "Deterministic lab fault injection.",
            f"Inverted {errors_injected} specified bit position(s): {flipped_indices}.",
        )
