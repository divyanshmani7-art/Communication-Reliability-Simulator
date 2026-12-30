"""Deterministic and Stochastic Bit-Corruption Primitives for CRS.

Supports explicit `random.Random` instances for reproducible simulation without
mutating global random state (legacy callers without `rng` remain compatible).

Channel Corruption Models (CRS Specification Section 23):
- Clean transmission (0 flips).
- Manual corruption (explicit positions; strict mode rejects duplicates & OOB).
- Single-bit corruption (1 random valid position).
- Fixed-count corruption (exact k distinct positions without replacement).
- Dense burst (contiguous span, 100% of bits flipped).
- Stochastic burst (contiguous span, endpoints always flipped, interior bits
  flipped with documented probability p_interior; 1-bit burst flips 1 bit).
- Multiple bursts (configurable overlap policy; effective corruption mask
  computed via XOR so overlapping double-flips are reported accurately).
- Frame erasure (complete loss of frame with probability p_erasure).
"""

from __future__ import annotations

import random
from typing import Dict, List, Optional, Sequence, Tuple, Union

from core.validation import (
    validate_binary_string,
    validate_bit_positions,
    validate_positive_int,
    validate_probability,
)


def _flip_char(c: str) -> str:
    return "1" if c == "0" else "0"


def apply_bit_flips(
    frame: str,
    positions: Sequence[int],
    *,
    allow_duplicates: bool = False,
) -> Tuple[str, Tuple[int, ...]]:
    """Flip bits in `frame` at `positions` and return (corrupted_frame, effective_flipped_positions).

    When `allow_duplicates=False` (default), duplicate positions raise `ValueError`.
    When `allow_duplicates=True`, repeated flips at the same position cancel mod 2
    and the returned tuple contains ONLY the effective net changed positions.
    """
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    if not allow_duplicates:
        validated = validate_bit_positions(positions, len(frame), allow_duplicates=False)
        corrupted = list(frame)
        for pos in validated:
            corrupted[pos] = _flip_char(corrupted[pos])
        return "".join(corrupted), validated

    # Validate bounds while tracking parity of flips per position
    flip_parity: Dict[int, int] = {}
    for pos in positions:
        if isinstance(pos, bool) or not isinstance(pos, int):
            raise TypeError(f"Position must be int, got {type(pos).__name__}.")
        if pos < 0 or pos >= len(frame):
            raise ValueError(f"Bit index {pos} out of range for frame length {len(frame)}.")
        flip_parity[pos] = flip_parity.get(pos, 0) ^ 1

    effective = tuple(sorted(pos for pos, parity in flip_parity.items() if parity == 1))
    corrupted = list(frame)
    for pos in effective:
        corrupted[pos] = _flip_char(corrupted[pos])
    return "".join(corrupted), effective


def clean_transmission(
    frame: str,
    return_indices: bool = False,
    rng: Optional[random.Random] = None,
) -> Union[str, Tuple[str, List[int]]]:
    """Transmit frame without introducing any bit errors."""
    if frame:
        validate_binary_string(frame, allow_empty=True, field_name="frame")
    if return_indices:
        return frame, []
    return frame


def single_bit_error(
    frame: str,
    return_indices: bool = False,
    rng: Optional[random.Random] = None,
) -> Union[str, Tuple[str, List[int]]]:
    """Invert exactly 1 uniformly selected valid position in `frame`."""
    if not frame:
        return ("", []) if return_indices else ""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    gen = rng if rng is not None else random
    pos = gen.randrange(len(frame))
    result_str, flipped = apply_bit_flips(frame, [pos])
    if return_indices:
        return result_str, list(flipped)
    return result_str


def multiple_bit_error(
    frame: str,
    number_of_errors: int,
    return_indices: bool = False,
    rng: Optional[random.Random] = None,
    strict: bool = False,
) -> Union[str, Tuple[str, List[int]]]:
    """Invert exactly `number_of_errors` distinct positions without replacement."""
    if not frame:
        if strict:
            raise ValueError("Cannot inject errors into an empty frame.")
        return ("", []) if return_indices else ""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    k = int(number_of_errors)
    if strict:
        validate_positive_int(k, "number_of_errors", min_val=0, max_val=len(frame))
        if k == 0:
            return (frame, []) if return_indices else frame
    else:
        k = max(1, min(k, len(frame)))

    gen = rng if rng is not None else random
    positions = sorted(gen.sample(range(len(frame)), k))
    result_str, flipped = apply_bit_flips(frame, positions)
    if return_indices:
        return result_str, list(flipped)
    return result_str


def burst_error(
    frame: str,
    burst_length: int,
    mode: str = "textbook",
    return_indices: bool = False,
    interior_prob: float = 0.5,
    start_position: Optional[int] = None,
    rng: Optional[random.Random] = None,
    strict: bool = False,
) -> Union[str, Tuple[str, List[int]]]:
    """Introduce a contiguous burst error of span `burst_length`.

    Semantics:
    - `burst_length == 1`: flips the single bit at `start`.
    - `mode == 'dense'` or `burst_length == 2`: flips every bit in `[start, start+burst_length)`.
    - `mode == 'textbook'` / `'stochastic'`: flips first and last bits of the span
      and independently flips each interior bit with probability `interior_prob`.
    """
    if not frame:
        if strict:
            raise ValueError("Cannot inject burst error into an empty frame.")
        return ("", []) if return_indices else ""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    validate_probability(interior_prob, "interior_prob")

    span = int(burst_length)
    if strict:
        validate_positive_int(span, "burst_length", min_val=1, max_val=len(frame))
    else:
        span = max(1, min(span, len(frame)))

    gen = rng if rng is not None else random
    max_start = len(frame) - span
    if start_position is not None:
        if strict and (start_position < 0 or start_position > max_start):
            raise ValueError(
                f"start_position {start_position} invalid for span {span} in frame of length {len(frame)}."
            )
        start = max(0, min(int(start_position), max_start))
    else:
        start = gen.randint(0, max_start) if max_start > 0 else 0

    end = start + span - 1
    positions: List[int] = []
    if span == 1:
        positions = [start]
    elif mode == "dense" or span == 2:
        positions = list(range(start, start + span))
    else:
        positions.append(start)
        for pos in range(start + 1, end):
            if gen.random() < interior_prob:
                positions.append(pos)
        positions.append(end)

    result_str, flipped = apply_bit_flips(frame, positions)
    if return_indices:
        return result_str, list(flipped)
    return result_str


def consecutive_burst_error(
    frame: str,
    burst_length: int,
    start_position: Optional[int] = None,
    return_indices: bool = False,
    rng: Optional[random.Random] = None,
    strict: bool = False,
) -> Union[str, Tuple[str, List[int]]]:
    """Dense burst: invert 100% of bits across a contiguous span of `burst_length`."""
    return burst_error(
        frame,
        burst_length=burst_length,
        mode="dense",
        return_indices=return_indices,
        start_position=start_position,
        rng=rng,
        strict=strict,
    )


def multiple_burst_error(
    frame: str,
    num_bursts: int = 2,
    burst_length: int = 3,
    return_indices: bool = False,
    allow_overlap: bool = False,
    interior_prob: float = 0.5,
    dense: bool = False,
    rng: Optional[random.Random] = None,
    strict: bool = False,
) -> Union[str, Tuple[str, List[int]]]:
    """Introduce multiple burst corruption regions across `frame`.

    Overlap policy:
    - `allow_overlap=False` (default): partitions the frame into `num_bursts` disjoint
      regions and places one burst per partition.
    - `allow_overlap=True`: places `num_bursts` independent bursts anywhere in the frame
      and computes the EFFECTIVE final corruption mask via XOR (mod-2 flip parity).
    """
    if not frame:
        if strict:
            raise ValueError("Cannot inject multiple bursts into an empty frame.")
        return ("", []) if return_indices else ""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    validate_probability(interior_prob, "interior_prob")

    frame_len = len(frame)
    gen = rng if rng is not None else random
    num_b = int(num_bursts)
    b_len = int(burst_length)

    if strict:
        validate_positive_int(num_b, "num_bursts", min_val=1)
        validate_positive_int(b_len, "burst_length", min_val=1, max_val=frame_len)
        if not allow_overlap and num_b * b_len > frame_len:
            raise ValueError(
                f"Cannot place {num_b} non-overlapping bursts of length {b_len} in frame of length {frame_len}."
            )
    else:
        num_b = max(1, num_b)
        b_len = max(1, min(b_len, frame_len))
        if not allow_overlap:
            while num_b * b_len > frame_len and b_len > 1:
                b_len -= 1
            if num_b * b_len > frame_len:
                num_b = max(1, frame_len // b_len)

    raw_flips: List[int] = []

    if allow_overlap:
        for _ in range(num_b):
            max_start = frame_len - b_len
            start = gen.randint(0, max_start) if max_start > 0 else 0
            end = start + b_len - 1
            if b_len == 1:
                raw_flips.append(start)
            elif dense or b_len == 2:
                raw_flips.extend(range(start, start + b_len))
            else:
                raw_flips.append(start)
                for p in range(start + 1, end):
                    if gen.random() < interior_prob:
                        raw_flips.append(p)
                raw_flips.append(end)
        result_str, effective = apply_bit_flips(frame, raw_flips, allow_duplicates=True)
    else:
        partition_size = frame_len // num_b
        for b_idx in range(num_b):
            part_start = b_idx * partition_size
            part_end = (b_idx + 1) * partition_size if b_idx < num_b - 1 else frame_len
            avail = part_end - part_start
            actual_len = min(b_len, avail)
            if actual_len < 1:
                continue
            max_offset = avail - actual_len
            start = part_start + (gen.randint(0, max_offset) if max_offset > 0 else 0)
            end = start + actual_len - 1
            if actual_len == 1:
                raw_flips.append(start)
            elif dense or actual_len == 2:
                raw_flips.extend(range(start, start + actual_len))
            else:
                raw_flips.append(start)
                for p in range(start + 1, end):
                    if gen.random() < interior_prob:
                        raw_flips.append(p)
                raw_flips.append(end)
        result_str, effective = apply_bit_flips(frame, raw_flips, allow_duplicates=False)

    if return_indices:
        return result_str, list(effective)
    return result_str


def manual_error(
    frame: str,
    positions: Sequence[int],
    return_indices: bool = False,
    strict: bool = False,
) -> Union[str, Tuple[str, List[int]]]:
    """Deterministically corrupt user-selected bit positions.

    In strict mode (used by CRS Channel models), rejects out-of-range and duplicate
    positions so the requested corruption weight is never silently altered.
    In legacy mode (`strict=False`), filters out-of-range positions and computes
    effective flip mask cleanly.
    """
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    if strict:
        result_str, effective = apply_bit_flips(frame, positions, allow_duplicates=False)
    else:
        in_range = [int(p) for p in positions if 0 <= int(p) < len(frame)]
        result_str, effective = apply_bit_flips(frame, in_range, allow_duplicates=True)
    if return_indices:
        return result_str, list(effective)
    return result_str
