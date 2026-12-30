"""Vertical Redundancy Check (VRC / Simple Parity) Algorithm.

Mathematical Properties (CRS Specification Section 14):
- Minimum Hamming distance: d_min = 2.
- Even parity: XOR of all encoded bits == 0.
- Odd parity: XOR of all encoded bits == 1.
- Guaranteed detection: every odd number of bit flips (1, 3, 5, ...).
- Guaranteed blind spot: every nonzero even number of bit flips (2, 4, 6, ...).
- Correction capability: none (0 bits).
- Empty-input policy: empty payloads are rejected (`ValueError`); received
  frames must contain at least 2 bits (1 payload bit + 1 parity bit).
- Complexity: O(k) time and O(k) space for k payload bits.
"""

from __future__ import annotations

from typing import Any, Dict, Tuple

from algorithms.base import ErrorControlAlgorithm
from core.models import (
    AlgorithmConfig,
    EncodedFrame,
    ReceiverResult,
    ReceiverStatus,
    TransmittedFrame,
)
from core.validation import validate_binary_string


def validate_binary(data: str) -> None:
    """Validate that the string consists only of '0' and '1' bits."""
    validate_binary_string(data, allow_empty=False, field_name="data")


def _normalize_parity_mode(mode: str) -> str:
    if not isinstance(mode, str):
        raise TypeError(f"Parity mode must be a string, got {type(mode).__name__}.")
    norm = mode.strip().lower()
    if norm not in ("even", "odd"):
        raise ValueError(f"Invalid parity mode: '{mode}'. Must be 'even' or 'odd'.")
    return norm


def compute_parity_bit(data: str, mode: str = "even") -> str:
    """Compute the single VRC parity bit for binary string `data`."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    norm_mode = _normalize_parity_mode(mode)
    xor_val = 0
    for ch in data:
        xor_val ^= (1 if ch == "1" else 0)
    if norm_mode == "even":
        return "0" if xor_val == 0 else "1"
    return "1" if xor_val == 0 else "0"


def add_parity(data: str, mode: str = "even") -> str:
    """Append a VRC parity bit to binary data.

    Reference example (Specification Section 14):
        Payload: '1011001' (four 1s)
        Even parity -> '10110010'
        Odd parity  -> '10110011'
    """
    parity_bit = compute_parity_bit(data, mode=mode)
    return data + parity_bit


def check_parity(frame: str, mode: str = "even") -> Tuple[bool, Dict[str, Any]]:
    """Verify whether a received frame satisfies the VRC parity invariant."""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    norm_mode = _normalize_parity_mode(mode)
    if len(frame) < 2:
        raise ValueError("VRC frame must contain at least 2 bits (payload + parity bit).")

    ones = frame.count("1")
    xor_all = ones % 2
    data_bits = frame[:-1]
    received_parity = frame[-1]
    expected_parity = compute_parity_bit(data_bits, mode=norm_mode)

    is_valid = (xor_all == 0) if norm_mode == "even" else (xor_all == 1)

    details = {
        "mode": norm_mode,
        "total_ones": ones,
        "xor_of_codeword": xor_all,
        "data_bits": data_bits,
        "received_parity": received_parity,
        "expected_parity": expected_parity,
        "is_valid": is_valid,
        "parity_match": received_parity == expected_parity,
    }
    return is_valid, details


def format_vrc_working(data: str, mode: str = "even") -> str:
    """Format step-by-step VRC calculation for educational display."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    norm_mode = _normalize_parity_mode(mode)
    ones = data.count("1")
    is_even = (ones % 2 == 0)
    par_bit = compute_parity_bit(data, mode=norm_mode)

    if norm_mode == "even":
        rule = "XOR of all encoded bits must equal 0 (even count of 1s)"
        reason = f"Payload 1s = {ones} ({'even -> append 0' if is_even else 'odd -> append 1'})"
    else:
        rule = "XOR of all encoded bits must equal 1 (odd count of 1s)"
        reason = f"Payload 1s = {ones} ({'even -> append 1' if is_even else 'odd -> append 0'})"

    lines = [
        "=" * 64,
        f" VERTICAL REDUNDANCY CHECK (VRC / {norm_mode.upper()} PARITY)",
        "=" * 64,
        f" Original Payload   : {data} ({len(data)} bits)",
        f" Parity Scheme      : {norm_mode.upper()} parity (d_min = 2)",
        f" Ones Count (HW)    : {ones}",
        f" Invariant Rule     : {rule}",
        f" Calculation Step   : {reason}",
        f" Parity Bit         : {par_bit}",
        f" Encoded Codeword   : {data} | {par_bit} -> {data + par_bit}",
        f" Code Rate R = k/n  : {len(data)}/{len(data) + 1} = {len(data) / (len(data) + 1):.4f}",
        "=" * 64,
    ]
    return "\n".join(lines)


class VRCAlgorithm(ErrorControlAlgorithm):
    """CRS typed implementation of Vertical Redundancy Check (VRC)."""

    def __init__(self, mode: str = "even"):
        self._mode = _normalize_parity_mode(mode)
        self._config = AlgorithmConfig.from_dict("vrc", {"mode": self._mode})

    @property
    def algorithm_id(self) -> str:
        return "vrc"

    @property
    def display_name(self) -> str:
        return f"VRC ({self._mode.capitalize()} Parity)"

    @property
    def config(self) -> AlgorithmConfig:
        return self._config

    @property
    def min_distance(self) -> int:
        return 2

    def encode(self, payload: str) -> EncodedFrame:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        encoded = add_parity(payload, mode=self._mode)
        return EncodedFrame(
            encoded_bits=encoded,
            algorithm_id=self.algorithm_id,
            original_payload_length=len(payload),
            padding_length=0,
            redundancy_length=1,
            negotiated_config=(("mode", self._mode),),
            payload_bit_positions=tuple(range(len(payload))),
        )

    def decode(self, frame: TransmittedFrame) -> ReceiverResult:
        try:
            validate_binary_string(frame.received_bits, allow_empty=False, field_name="received_bits")
        except (TypeError, ValueError) as exc:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=str(exc),
            )
        if len(frame.received_bits) < 2:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason="VRC frame must have length >= 2 bits.",
            )
        mode = frame.config_dict().get("mode", self._mode)
        is_valid, details = check_parity(frame.received_bits, mode=mode)
        syndrome = "0" if is_valid else "1"
        if is_valid:
            return ReceiverResult(
                status=ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
                error_indicated=False,
                decoded_payload=details["data_bits"],
                syndrome_or_check=syndrome,
                observations=tuple(sorted(details.items())),
            )
        return ReceiverResult(
            status=ReceiverStatus.REJECTED_ERROR_DETECTED,
            error_indicated=True,
            decoded_payload=None,
            syndrome_or_check=syndrome,
            observations=tuple(sorted(details.items())),
            failure_reason=f"VRC {mode} parity check failed (codeword XOR = {details['xor_of_codeword']}).",
        )

    def trace(self, payload: str) -> Dict[str, Any]:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        par = compute_parity_bit(payload, mode=self._mode)
        return {
            "algorithm": self.display_name,
            "mode": self._mode,
            "payload": payload,
            "ones_count": payload.count("1"),
            "parity_bit": par,
            "encoded_frame": payload + par,
            "formatted_text": format_vrc_working(payload, mode=self._mode),
        }


# Backward-compatible aliases
add_vrc = add_parity
check_vrc = check_parity


def add_even_parity(data: str) -> str:
    """Add even parity bit to data (backward-compatible wrapper)."""
    return add_parity(data, mode="even")


def check_even_parity(frame: str) -> bool:
    """Check even parity of frame (backward-compatible wrapper)."""
    is_valid, _ = check_parity(frame, mode="even")
    return is_valid
