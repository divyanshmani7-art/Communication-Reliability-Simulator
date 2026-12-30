"""Internet Checksum (RFC 1071 16-bit One's-Complement) & Educational Word Checksum.

Mathematical Properties (CRS Specification Section 19):
- Standard RFC 1071 operates on big-endian 16-bit words (`word_size=16`).
- Odd byte lengths are padded with a single trailing 0x00 byte ONLY during
  summation (calculation padding is NOT appended to transmitted bytes).
- Performs one's-complement addition with end-around carry folding, then takes
  the bitwise one's complement of the folded sum.
- Verification sums all protected words plus the received checksum word.
  Under valid one's-complement arithmetic, `sum + ~sum == 0xFFFF` (negative zero).
  One's-complement arithmetic has two representations of zero: +0 (`0x0000`) and
  -0 (`0xFFFF`). RFC 1071 generates `0xFFFF` for all-zero data and `0x0000` when
  the data sum itself is `0xFFFF` (e.g., all-one data `0xFFFF`).
- Known limitations:
  * Word-order invariant (swapping 16-bit words leaves the checksum unchanged).
  * Compensating carries across words can cancel even OR odd numbers of bit flips
    (e.g., two +1 flips in bit 0 and one -2 flip in bit 1 cancel: 3-bit error missed!).
  * Inserting/deleting all-zero 16-bit words does not change the checksum.
- Protocol-specific header/pseudo-header framing lives in `traffic/checksum_audit.py`.
- Complexity: O(N) time in byte/word count, O(1) extra space.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from algorithms.base import ErrorControlAlgorithm
from core.models import (
    AlgorithmConfig,
    EncodedFrame,
    ReceiverResult,
    ReceiverStatus,
    TransmittedFrame,
)
from core.validation import validate_binary_string, validate_bytes, validate_positive_int


def ones_complement_sum(
    words: List[int],
    word_size: int = 16,
) -> Tuple[int, List[Dict[str, Any]]]:
    """Perform one's-complement addition with full end-around carry folding."""
    validate_positive_int(word_size, "word_size", min_val=1, max_val=64)
    mask = (1 << word_size) - 1
    total = 0
    steps: List[Dict[str, Any]] = []

    for idx, w in enumerate(words):
        if w < 0 or w > mask:
            raise ValueError(f"Word {w} out of range for {word_size}-bit unsigned word.")
        raw_sum = total + w
        carry = raw_sum >> word_size
        wrapped = (raw_sum & mask) + carry
        # Fold any secondary carry generated when adding the end-around carry
        while wrapped >> word_size:
            c2 = wrapped >> word_size
            carry += c2
            wrapped = (wrapped & mask) + c2

        steps.append(
            {
                "step": idx + 1,
                "word_val": w,
                "word_hex": f"0x{w:0{(word_size + 3) // 4}X}",
                "word_bin": format(w, f"0{word_size}b"),
                "previous_total": total,
                "carry": carry,
                "new_total": wrapped,
            }
        )
        total = wrapped

    return total, steps


def internet_checksum_bytes(data: bytes) -> int:
    """Compute the RFC 1071 16-bit big-endian Internet checksum over raw bytes.

    Odd byte lengths are padded with a trailing 0x00 byte for calculation only;
    the caller's input bytes are never mutated.

    Reference vectors (Specification Section 19):
        b'\\x12\\x34\\x56\\x78' -> sum 0x68AC -> checksum 0x9753
        b'\\xFF\\xFF\\x00\\x01' -> folded sum 0x0001 -> checksum 0xFFFE
    """
    raw = validate_bytes(data, allow_empty=True, max_bytes=None, field_name="data")
    if len(raw) == 0:
        return 0xFFFF

    calc_bytes = raw + b"\x00" if (len(raw) % 2 == 1) else raw
    total = 0
    for i in range(0, len(calc_bytes), 2):
        word = (calc_bytes[i] << 8) | calc_bytes[i + 1]
        total += word
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def verify_internet_checksum_bytes(
    data_with_checksum: bytes,
    *,
    allow_positive_zero: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    """Verify RFC 1071 16-bit Internet checksum over bytes that include the checksum field.

    Args:
        data_with_checksum: Complete big-endian byte sequence containing the
            16-bit checksum field in place (or appended).
        allow_positive_zero: If False (default, RFC 1071 standard), requires
            folded sum == 0xFFFF (`(~sum & 0xFFFF) == 0`). If True, also accepts
            all-zero `+0` (`0x0000`) representation.
    """
    raw = validate_bytes(data_with_checksum, allow_empty=False, max_bytes=None, field_name="data_with_checksum")
    calc_padded = len(raw) % 2 == 1
    calc_bytes = raw + b"\x00" if calc_padded else raw

    words = [(calc_bytes[i] << 8) | calc_bytes[i + 1] for i in range(0, len(calc_bytes), 2)]
    folded_sum, steps = ones_complement_sum(words, word_size=16)
    complement = (~folded_sum) & 0xFFFF

    is_valid = (folded_sum == 0xFFFF) or (allow_positive_zero and folded_sum == 0x0000)

    return is_valid, {
        "word_count": len(words),
        "calculation_pad_byte_added": calc_padded,
        "folded_sum": folded_sum,
        "folded_sum_hex": f"0x{folded_sum:04X}",
        "complement": complement,
        "complement_hex": f"0x{complement:04X}",
        "is_valid": is_valid,
        "steps": steps,
    }


def pad_to_word_boundary(data: str, word_size: int = 16) -> Tuple[str, int]:
    """Pad binary string with trailing '0' bits so its bit length is a multiple of `word_size`."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    validate_positive_int(word_size, "word_size", min_val=1, max_val=64)
    remainder = len(data) % word_size
    if remainder != 0:
        padding_needed = word_size - remainder
        return data + ("0" * padding_needed), padding_needed
    return data, 0


def calculate_checksum(
    data: str,
    word_size: int = 8,
) -> Tuple[str, Dict[str, Any]]:
    """Compute one's-complement checksum for a binary string (default 8-bit for legacy compatibility)."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    validate_positive_int(word_size, "word_size", min_val=1, max_val=64)

    padded_data, pad_count = pad_to_word_boundary(data, word_size)
    num_blocks = len(padded_data) // word_size
    blocks = [
        int(padded_data[i * word_size : (i + 1) * word_size], 2)
        for i in range(num_blocks)
    ]

    total, steps = ones_complement_sum(blocks, word_size)
    mask = (1 << word_size) - 1
    checksum_val = (~total) & mask
    checksum_bin = format(checksum_val, f"0{word_size}b")
    hex_w = (word_size + 3) // 4

    details = {
        "word_size": word_size,
        "original_payload_length": len(data),
        "pad_count": pad_count,
        "blocks": blocks,
        "blocks_bin": [format(b, f"0{word_size}b") for b in blocks],
        "blocks_hex": [f"0x{b:0{hex_w}X}" for b in blocks],
        "sum_before_complement": total,
        "sum_before_complement_hex": f"0x{total:0{hex_w}X}",
        "sum_before_complement_bin": format(total, f"0{word_size}b"),
        "checksum_val": checksum_val,
        "checksum_hex": f"0x{checksum_val:0{hex_w}X}",
        "checksum_bin": checksum_bin,
        "steps": steps,
    }
    return checksum_bin, details


def add_checksum(data: str, word_size: int = 8) -> str:
    """Encode binary data by appending padding (if needed) and the checksum word."""
    padded_data, _ = pad_to_word_boundary(data, word_size)
    checksum_bin, _ = calculate_checksum(padded_data, word_size=word_size)
    return padded_data + checksum_bin


def check_checksum(frame: str, word_size: int = 8) -> bool:
    """Verify frame integrity using one's-complement checksum."""
    is_valid, _ = verify_checksum_detailed(frame, word_size=word_size)
    return is_valid


def verify_checksum_detailed(
    frame: str,
    word_size: int = 8,
    original_payload_length: Optional[int] = None,
) -> Tuple[bool, Dict[str, Any]]:
    """Verify binary frame with full one's-complement arithmetic diagnostics."""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    validate_positive_int(word_size, "word_size", min_val=1, max_val=64)

    if len(frame) < word_size * 2 or len(frame) % word_size != 0:
        return False, {
            "is_valid": False,
            "error": (
                f"Frame length {len(frame)} is not a valid multiple of word size {word_size} "
                f"(minimum {word_size * 2} bits)."
            ),
        }

    num_blocks = len(frame) // word_size
    blocks = [
        int(frame[i * word_size : (i + 1) * word_size], 2) for i in range(num_blocks)
    ]

    total, steps = ones_complement_sum(blocks, word_size)
    mask = (1 << word_size) - 1
    is_valid = total == mask
    complement_result = (~total) & mask
    hex_w = (word_size + 3) // 4

    padded_payload = frame[:-word_size]
    decoded_payload = padded_payload
    if original_payload_length is not None:
        if original_payload_length < 0 or original_payload_length > len(padded_payload):
            return False, {
                "is_valid": False,
                "error": (
                    f"Negotiated original_payload_length ({original_payload_length}) exceeds "
                    f"payload field length ({len(padded_payload)})."
                ),
            }
        decoded_payload = padded_payload[:original_payload_length]

    details = {
        "word_size": word_size,
        "num_blocks": num_blocks,
        "blocks": blocks,
        "blocks_bin": [format(b, f"0{word_size}b") for b in blocks],
        "final_sum": total,
        "final_sum_hex": f"0x{total:0{hex_w}X}",
        "expected_sum": mask,
        "expected_sum_hex": f"0x{mask:0{hex_w}X}",
        "complement_result": complement_result,
        "complement_result_hex": f"0x{complement_result:0{hex_w}X}",
        "is_valid": is_valid,
        "decoded_payload": decoded_payload,
        "steps": steps,
    }
    return is_valid, details


def format_checksum_working(data: str, word_size: int = 16) -> str:
    """Format step-by-step Internet Checksum calculation for educational display."""
    checksum_bin, details = calculate_checksum(data, word_size=word_size)
    blocks_bin = details["blocks_bin"]
    steps = details["steps"]
    hex_w = (word_size + 3) // 4
    padded_data, _ = pad_to_word_boundary(data, word_size)

    title = (
        "INTERNET CHECKSUM (16-BIT, RFC 1071)"
        if word_size == 16
        else f"ONE'S-COMPLEMENT CHECKSUM ({word_size}-BIT EDUCATIONAL)"
    )
    lines = [
        "=" * 64,
        f" {title}",
        "=" * 64,
        f" Original Payload : {data} ({len(data)} bits)",
        f" Word Size        : {word_size} bits | Words: {len(blocks_bin)} | Trailing Zero Pad: {details['pad_count']} bits",
        "-" * 64,
    ]
    for idx, b in enumerate(blocks_bin):
        lines.append(f"  Word {idx + 1}: {b} (0x{int(b, 2):0{hex_w}X})")
    lines.append("-" * 64)
    lines.append(" One's-Complement Summation (with end-around carry folding):")
    for s in steps:
        p_tot = format(s["previous_total"], f"0{word_size}b")
        n_tot = format(s["new_total"], f"0{word_size}b")
        lines.append(f"  Step {s['step']}: {p_tot} + {s['word_bin']} ({s['word_hex']})")
        if s["carry"] > 0:
            lines.append(f"          End-around carry = {s['carry']} folded into LSB")
        lines.append(f"          Sum = {n_tot} (0x{s['new_total']:0{hex_w}X})")

    lines.extend(
        [
            "-" * 64,
            f" Folded Sum       : {details['sum_before_complement_bin']} ({details['sum_before_complement_hex']})",
            f" Bitwise NOT (~)  : {checksum_bin} ({details['checksum_hex']})",
            f" Encoded Frame    : {padded_data + checksum_bin}",
            "=" * 64,
        ]
    )
    return "\n".join(lines)


class InternetChecksumAlgorithm(ErrorControlAlgorithm):
    """CRS typed implementation of One's-Complement Internet Checksum (default 16-bit RFC 1071)."""

    def __init__(self, word_size: int = 16):
        self._word_size = validate_positive_int(word_size, "word_size", min_val=4, max_val=32)
        self._config = AlgorithmConfig.from_dict("internet_checksum", {"word_size": self._word_size})

    @property
    def algorithm_id(self) -> str:
        return "internet_checksum"

    @property
    def display_name(self) -> str:
        if self._word_size == 16:
            return "Internet Checksum (16-bit RFC 1071)"
        return f"One's-Complement Checksum ({self._word_size}-bit)"

    @property
    def config(self) -> AlgorithmConfig:
        return self._config

    @property
    def min_distance(self) -> int:
        return 2

    def encode(self, payload: str) -> EncodedFrame:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        padded, pad_count = pad_to_word_boundary(payload, self._word_size)
        chk_bin, _ = calculate_checksum(padded, word_size=self._word_size)
        encoded = padded + chk_bin
        return EncodedFrame(
            encoded_bits=encoded,
            algorithm_id=self.algorithm_id,
            original_payload_length=len(payload),
            padding_length=pad_count,
            redundancy_length=self._word_size,
            negotiated_config=(
                ("original_payload_length", len(payload)),
                ("word_size", self._word_size),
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
        word_size = int(cfg.get("word_size", self._word_size))
        orig_len = cfg.get("original_payload_length")

        is_valid, details = verify_checksum_detailed(
            frame.received_bits,
            word_size=word_size,
            original_payload_length=orig_len,
        )
        if "error" in details:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=details["error"],
            )

        if is_valid:
            return ReceiverResult(
                status=ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
                error_indicated=False,
                decoded_payload=details["decoded_payload"],
                syndrome_or_check=details["complement_result_hex"],
                observations=(
                    ("final_sum_hex", details["final_sum_hex"]),
                    ("expected_sum_hex", details["expected_sum_hex"]),
                    ("word_size", word_size),
                ),
            )
        return ReceiverResult(
            status=ReceiverStatus.REJECTED_ERROR_DETECTED,
            error_indicated=True,
            decoded_payload=None,
            syndrome_or_check=details["complement_result_hex"],
            observations=(
                ("final_sum_hex", details["final_sum_hex"]),
                ("expected_sum_hex", details["expected_sum_hex"]),
                ("word_size", word_size),
            ),
            failure_reason=(
                f"Checksum mismatch: folded sum {details['final_sum_hex']} != {details['expected_sum_hex']}."
            ),
        )

    def trace(self, payload: str) -> Dict[str, Any]:
        chk_bin, details = calculate_checksum(payload, word_size=self._word_size)
        return {
            **details,
            "encoded_frame": add_checksum(payload, word_size=self._word_size),
            "formatted_text": format_checksum_working(payload, word_size=self._word_size),
        }
