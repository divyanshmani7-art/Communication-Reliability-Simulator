"""Longitudinal Redundancy Check (LRC) Algorithm.

Mathematical Properties (CRS Specification Section 15):
- Organizes the payload into fixed-width rows (`block_size`, default 8 bits).
- Trailing-zero padding is appended when `len(payload) % block_size != 0`;
  the original payload length is preserved explicitly as pre-negotiated metadata
  (never removed via ambiguous string trimming).
- Column-wise XOR produces an `block_size`-bit Block Check Character (BCC).
- Guarantees: detects all single-bit errors and all burst errors of length
  <= `block_size` (since every bit within such a burst falls in a distinct column).
- Limitation: column-only LRC is NOT equivalent to full two-dimensional parity;
  any even number of bit flips in the exact same column cancels out, so arbitrary
  2-bit corruption is NOT guaranteed to be detected (d_min = 2).
- Empty-input policy: empty payloads are rejected (`ValueError`).
- Complexity: O(k) time and O(k) space for fixed block width.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple, Union

from algorithms.base import ErrorControlAlgorithm
from core.models import (
    AlgorithmConfig,
    EncodedFrame,
    ReceiverResult,
    ReceiverStatus,
    TransmittedFrame,
)
from core.validation import validate_binary_string, validate_positive_int


def pad_to_block_boundary(data: str, block_size: int = 8) -> Tuple[str, int]:
    """Pad binary data with trailing '0' bits so length is a multiple of `block_size`."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    validate_positive_int(block_size, "block_size", min_val=1, max_val=256)
    remainder = len(data) % block_size
    if remainder != 0:
        padding_needed = block_size - remainder
        return data + ("0" * padding_needed), padding_needed
    return data, 0


def calculate_lrc(
    data: str,
    block_size: int = 8,
    parity_mode: str = "even",
) -> Tuple[str, Dict[str, Any]]:
    """Compute column-wise LRC block check character for a binary string.

    Reference example (Specification Section 15):
        Rows: '10110010', '01101100'
        Even-parity LRC: '11011110'
    """
    validate_binary_string(data, allow_empty=False, field_name="data")
    validate_positive_int(block_size, "block_size", min_val=1, max_val=256)
    mode = parity_mode.strip().lower()
    if mode not in ("even", "odd"):
        raise ValueError(f"Invalid parity_mode '{parity_mode}'; must be 'even' or 'odd'.")

    padded_data, pad_count = pad_to_block_boundary(data, block_size)
    num_blocks = len(padded_data) // block_size
    blocks: List[str] = [
        padded_data[i * block_size : (i + 1) * block_size] for i in range(num_blocks)
    ]

    col_ones_counts: List[int] = []
    lrc_bits: List[str] = []
    for c in range(block_size):
        ones = sum(1 for b in blocks if b[c] == "1")
        col_ones_counts.append(ones)
        if mode == "even":
            lrc_bits.append("0" if ones % 2 == 0 else "1")
        else:
            lrc_bits.append("1" if ones % 2 == 0 else "0")

    lrc_block = "".join(lrc_bits)
    details = {
        "block_size": block_size,
        "parity_mode": mode,
        "original_payload_length": len(data),
        "num_blocks": num_blocks,
        "pad_count": pad_count,
        "blocks": blocks,
        "col_ones_counts": col_ones_counts,
        "lrc_block": lrc_block,
    }
    return lrc_block, details


def add_lrc(data: str, block_size: int = 8, parity_mode: str = "even") -> str:
    """Encode data by appending trailing-zero padding (if needed) and the LRC block."""
    padded_data, _ = pad_to_block_boundary(data, block_size)
    lrc_block, _ = calculate_lrc(padded_data, block_size=block_size, parity_mode=parity_mode)
    return padded_data + lrc_block


def check_lrc(
    frame: str,
    block_size: int = 8,
    parity_mode: str = "even",
    original_payload_length: Optional[int] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Verify a complete received LRC frame (data blocks + trailing BCC block)."""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    validate_positive_int(block_size, "block_size", min_val=1, max_val=256)
    mode = parity_mode.strip().lower()
    if mode not in ("even", "odd"):
        raise ValueError(f"Invalid parity_mode '{parity_mode}'; must be 'even' or 'odd'.")

    if len(frame) < block_size * 2 or len(frame) % block_size != 0:
        return False, {
            "is_valid": False,
            "error_message": (
                f"Frame length {len(frame)} must be a multiple of block_size {block_size} "
                f"and at least {block_size * 2} bits."
            ),
        }

    num_total_blocks = len(frame) // block_size
    num_data_blocks = num_total_blocks - 1
    data_payload_padded = frame[: num_data_blocks * block_size]
    received_lrc = frame[num_data_blocks * block_size :]

    data_blocks = [
        data_payload_padded[i * block_size : (i + 1) * block_size]
        for i in range(num_data_blocks)
    ]

    expected_lrc_bits: List[str] = []
    col_counts: List[int] = []
    failed_columns: List[int] = []
    syndrome_bits: List[str] = []

    for c in range(block_size):
        ones = sum(1 for b in data_blocks if b[c] == "1")
        col_counts.append(ones)
        exp_bit = ("0" if ones % 2 == 0 else "1") if mode == "even" else ("1" if ones % 2 == 0 else "0")
        expected_lrc_bits.append(exp_bit)
        mismatch = exp_bit != received_lrc[c]
        syndrome_bits.append("1" if mismatch else "0")
        if mismatch:
            failed_columns.append(c)

    expected_lrc = "".join(expected_lrc_bits)
    is_valid = len(failed_columns) == 0

    decoded_payload = data_payload_padded
    if original_payload_length is not None:
        if original_payload_length < 0 or original_payload_length > len(data_payload_padded):
            return False, {
                "is_valid": False,
                "error_message": (
                    f"Negotiated original_payload_length ({original_payload_length}) is inconsistent "
                    f"with padded data length ({len(data_payload_padded)})."
                ),
            }
        decoded_payload = data_payload_padded[:original_payload_length]

    details = {
        "is_valid": is_valid,
        "block_size": block_size,
        "parity_mode": mode,
        "num_data_blocks": num_data_blocks,
        "data_blocks": data_blocks,
        "received_lrc": received_lrc,
        "expected_lrc": expected_lrc,
        "syndrome": "".join(syndrome_bits),
        "col_counts": col_counts,
        "failed_columns": failed_columns,
        "decoded_payload": decoded_payload,
    }
    return is_valid, details


def format_lrc_working(
    data_or_details: Union[str, Dict[str, Any]],
    block_size: int = 8,
    parity_mode: str = "even",
) -> str:
    """Format step-by-step LRC column-parity table for educational display."""
    if isinstance(data_or_details, str):
        _, details = calculate_lrc(data_or_details, block_size=block_size, parity_mode=parity_mode)
    else:
        details = data_or_details

    blocks = details.get("blocks", details.get("data_blocks", []))
    block_size = details.get("block_size", block_size)
    lrc_block = details.get("lrc_block", details.get("expected_lrc", ""))
    counts = details.get("col_ones_counts", details.get("col_counts", []))
    failed_cols = set(details.get("failed_columns", []))
    pad_count = details.get("pad_count", 0)

    lines = [
        "=" * 64,
        " LONGITUDINAL REDUNDANCY CHECK (LRC - COLUMN PARITY)",
        "=" * 64,
        f" Block Width: {block_size} bits | Data Rows: {len(blocks)} | Trailing Zero Padding: {pad_count} bit(s)",
        " Note: Column-only LRC does NOT guarantee detection of arbitrary 2-bit errors.",
        "-" * 64,
        "       " + " ".join(f"C{c}" for c in range(block_size)),
        "     +" + "-" * (block_size * 3 + 1),
    ]
    for idx, blk in enumerate(blocks):
        lines.append(f" B{idx:<2} | " + "  ".join(blk))
    lines.append("     +" + "-" * (block_size * 3 + 1))
    if counts:
        lines.append(" 1s  | " + " ".join(f"{cnt:>2}" for cnt in counts))
    lines.append(" LRC | " + "  ".join(lrc_block))
    if "received_lrc" in details:
        lines.append(" RX  | " + "  ".join(details["received_lrc"]))
        lines.append(" MIS | " + " ".join(" ^" if c in failed_cols else "  " for c in range(block_size)))
    lines.append("=" * 64)
    return "\n".join(lines)


class LRCAlgorithm(ErrorControlAlgorithm):
    """CRS typed implementation of Longitudinal Redundancy Check (LRC)."""

    def __init__(self, block_size: int = 8, parity_mode: str = "even"):
        self._block_size = validate_positive_int(block_size, "block_size", min_val=1, max_val=256)
        mode = parity_mode.strip().lower()
        if mode not in ("even", "odd"):
            raise ValueError(f"Invalid parity_mode '{parity_mode}'.")
        self._parity_mode = mode
        self._config = AlgorithmConfig.from_dict(
            "lrc", {"block_size": self._block_size, "parity_mode": self._parity_mode}
        )

    @property
    def algorithm_id(self) -> str:
        return "lrc"

    @property
    def display_name(self) -> str:
        return f"LRC ({self._block_size}-bit {self._parity_mode})"

    @property
    def config(self) -> AlgorithmConfig:
        return self._config

    @property
    def min_distance(self) -> int:
        return 2

    def encode(self, payload: str) -> EncodedFrame:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        padded, pad_count = pad_to_block_boundary(payload, self._block_size)
        lrc_block, _ = calculate_lrc(padded, block_size=self._block_size, parity_mode=self._parity_mode)
        encoded = padded + lrc_block
        return EncodedFrame(
            encoded_bits=encoded,
            algorithm_id=self.algorithm_id,
            original_payload_length=len(payload),
            padding_length=pad_count,
            redundancy_length=self._block_size,
            negotiated_config=(
                ("block_size", self._block_size),
                ("original_payload_length", len(payload)),
                ("parity_mode", self._parity_mode),
            ),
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
        cfg = frame.config_dict()
        block_size = int(cfg.get("block_size", self._block_size))
        parity_mode = str(cfg.get("parity_mode", self._parity_mode))
        orig_len = cfg.get("original_payload_length")

        if len(frame.received_bits) < block_size * 2 or len(frame.received_bits) % block_size != 0:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=(
                    f"Frame length {len(frame.received_bits)} invalid for LRC block_size={block_size}."
                ),
            )

        is_valid, details = check_lrc(
            frame.received_bits,
            block_size=block_size,
            parity_mode=parity_mode,
            original_payload_length=orig_len,
        )
        if "error_message" in details:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=details["error_message"],
            )

        syndrome = details["syndrome"]
        if is_valid:
            return ReceiverResult(
                status=ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
                error_indicated=False,
                decoded_payload=details["decoded_payload"],
                syndrome_or_check=syndrome,
                observations=(
                    ("failed_columns", tuple(details["failed_columns"])),
                    ("expected_lrc", details["expected_lrc"]),
                    ("received_lrc", details["received_lrc"]),
                ),
            )
        return ReceiverResult(
            status=ReceiverStatus.REJECTED_ERROR_DETECTED,
            error_indicated=True,
            decoded_payload=None,
            syndrome_or_check=syndrome,
            observations=(
                ("failed_columns", tuple(details["failed_columns"])),
                ("expected_lrc", details["expected_lrc"]),
                ("received_lrc", details["received_lrc"]),
            ),
            failure_reason=f"LRC column parity mismatch on column(s): {details['failed_columns']}.",
        )

    def trace(self, payload: str) -> Dict[str, Any]:
        lrc_block, details = calculate_lrc(payload, block_size=self._block_size, parity_mode=self._parity_mode)
        return {
            **details,
            "encoded_frame": add_lrc(payload, block_size=self._block_size, parity_mode=self._parity_mode),
            "formatted_text": format_lrc_working(details, block_size=self._block_size, parity_mode=self._parity_mode),
        }
