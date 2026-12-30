"""Hamming (7,4) Single-Error-Correcting Linear Block Code.

Mathematical Properties (CRS Specification Section 20):
- One-based bit positions per 7-bit codeword:
    1: P1 (even parity over {1, 3, 5, 7}: P1 = D1 ^ D2 ^ D4)
    2: P2 (even parity over {2, 3, 6, 7}: P2 = D1 ^ D3 ^ D4)
    3: D1
    4: P4 (even parity over {4, 5, 6, 7}: P4 = D2 ^ D3 ^ D4)
    5: D2
    6: D3
    7: D4
- Reference payload '1011' -> codeword '0110011'.
- Syndrome: S = S1 + 2*S2 + 4*S4 where:
    S1 = b1 ^ b3 ^ b5 ^ b7
    S2 = b2 ^ b3 ^ b6 ^ b7
    S4 = b4 ^ b5 ^ b6 ^ b7
- Minimum Hamming distance: d_min = 3.
  * Guaranteed unique correction of any 1-bit error per 7-bit block.
  * Guaranteed detection of up to 2 errors ONLY when used strictly as a detector.
  * Standard single-error decoding ALWAYS miscorrects any 2-bit error in a block
    (moving to an unintended valid codeword at distance 1 from the received word).
  * Receiver NEVER claims a correction succeeded using receiver observations alone;
    only the independent Evaluator compares against ground truth.
- Complexity: O(k) time and O(k) space (linear in number of 4-bit blocks).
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
from core.validation import validate_binary_string


def validate_binary(data: str) -> None:
    """Validate that `data` is a non-empty binary string."""
    validate_binary_string(data, allow_empty=False, field_name="data")


def pad_to_nibble_boundary(data: str) -> Tuple[str, int]:
    """Pad binary data with trailing '0' bits so length is a multiple of 4 bits."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    rem = len(data) % 4
    if rem != 0:
        pad_count = 4 - rem
        return data + ("0" * pad_count), pad_count
    return data, 0


def encode_74_block(nibble: str) -> str:
    """Encode a 4-bit data nibble into a 7-bit Hamming (7,4) codeword."""
    validate_binary_string(nibble, allow_empty=False, field_name="nibble")
    if len(nibble) != 4:
        raise ValueError(f"Nibble must be exactly 4 binary bits, got length {len(nibble)}.")

    d1, d2, d3, d4 = int(nibble[0]), int(nibble[1]), int(nibble[2]), int(nibble[3])
    p1 = d1 ^ d2 ^ d4
    p2 = d1 ^ d3 ^ d4
    p4 = d2 ^ d3 ^ d4
    return f"{p1}{p2}{d1}{p4}{d2}{d3}{d4}"


def decode_74_block(block: str) -> Tuple[str, str, Dict[str, Any]]:
    """Decode a 7-bit Hamming (7,4) block using syndrome decoding.

    Reports only receiver-side observations (syndrome and attempted bit flip).
    """
    validate_binary_string(block, allow_empty=False, field_name="block")
    if len(block) != 7:
        raise ValueError(f"Block must be exactly 7 binary bits, got length {len(block)}.")

    bits = [int(c) for c in block]
    b1, b2, b3, b4, b5, b6, b7 = bits

    s1 = b1 ^ b3 ^ b5 ^ b7
    s2 = b2 ^ b3 ^ b6 ^ b7
    s4 = b4 ^ b5 ^ b6 ^ b7

    syndrome_int = s1 + (2 * s2) + (4 * s4)
    syndrome_bin = f"{s4}{s2}{s1}"

    corrected_bits = list(bits)
    error_detected = syndrome_int != 0
    error_pos_1based = syndrome_int if error_detected else None

    if error_detected:
        corrected_bits[syndrome_int - 1] ^= 1

    corrected_block_str = "".join(str(b) for b in corrected_bits)
    extracted_data = f"{corrected_bits[2]}{corrected_bits[4]}{corrected_bits[5]}{corrected_bits[6]}"

    diag = {
        "received_block": block,
        "s1": s1,
        "s2": s2,
        "s4": s4,
        "syndrome_bin": syndrome_bin,
        "syndrome_int": syndrome_int,
        "error_detected": error_detected,
        "correction_attempted": error_detected,
        "error_position": error_pos_1based,  # 1-based Hamming position (1..7) or None
        "corrected_block": corrected_block_str,
        "extracted_data": extracted_data,
    }
    return corrected_block_str, extracted_data, diag


def hamming_encode(data_bits: str) -> str:
    """Encode multi-block binary payload into concatenated 7-bit Hamming (7,4) codewords."""
    padded_data, _ = pad_to_nibble_boundary(data_bits)
    blocks = [padded_data[i : i + 4] for i in range(0, len(padded_data), 4)]
    return "".join(encode_74_block(nibble) for nibble in blocks)


def hamming_decode(
    received_bits: str,
    original_payload_len: Optional[int] = None,
) -> Tuple[str, str, List[Dict[str, Any]]]:
    """Decode received 7-bit Hamming (7,4) blocks and strip negotiated padding length."""
    validate_binary_string(received_bits, allow_empty=False, field_name="received_bits")
    if len(received_bits) % 7 != 0:
        raise ValueError(
            f"Received bitstring length ({len(received_bits)}) must be a multiple of 7 for Hamming (7,4)."
        )

    num_blocks = len(received_bits) // 7
    corrected_blocks: List[str] = []
    extracted_data_list: List[str] = []
    block_info: List[Dict[str, Any]] = []

    for i in range(num_blocks):
        blk = received_bits[i * 7 : (i + 1) * 7]
        corr_blk, data_nibble, diag = decode_74_block(blk)
        diag["block_index"] = i
        corrected_blocks.append(corr_blk)
        extracted_data_list.append(data_nibble)
        block_info.append(diag)

    full_corrected = "".join(corrected_blocks)
    full_data = "".join(extracted_data_list)

    if original_payload_len is not None:
        if original_payload_len < 0 or original_payload_len > len(full_data):
            raise ValueError(
                f"original_payload_len ({original_payload_len}) out of range for {len(full_data)} decoded bits."
            )
        full_data = full_data[:original_payload_len]

    return full_corrected, full_data, block_info


def format_hamming_working(data: str) -> str:
    """Format step-by-step Hamming (7,4) encoding trace with explicit 1-based positions."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    padded_data, pad_count = pad_to_nibble_boundary(data)
    nibbles = [padded_data[i : i + 4] for i in range(0, len(padded_data), 4)]

    lines = [
        "=" * 68,
        " HAMMING (7,4) FORWARD ERROR CORRECTION (d_min = 3)",
        "=" * 68,
        f" Original Payload     : {data} ({len(data)} bits)",
        f" Trailing Zero Pad    : {pad_count} bit(s) -> Padded: {padded_data}",
        f" 4-bit Data Blocks    : {len(nibbles)} block(s)",
        " 1-Based Positions    : [1:P1, 2:P2, 3:D1, 4:P4, 5:D2, 6:D3, 7:D4]",
        " Parity Equations     : P1=D1^D2^D4, P2=D1^D3^D4, P4=D2^D3^D4",
        "-" * 68,
    ]

    encoded_blocks: List[str] = []
    for idx, nib in enumerate(nibbles):
        d1, d2, d3, d4 = int(nib[0]), int(nib[1]), int(nib[2]), int(nib[3])
        p1 = d1 ^ d2 ^ d4
        p2 = d1 ^ d3 ^ d4
        p4 = d2 ^ d3 ^ d4
        cw = f"{p1}{p2}{d1}{p4}{d2}{d3}{d4}"
        encoded_blocks.append(cw)
        lines.append(
            f" Block {idx + 1}: Nibble={nib} -> P1={p1}, P2={p2}, P4={p4} -> Codeword={cw}"
        )

    full = "".join(encoded_blocks)
    lines.extend(
        [
            "-" * 68,
            f" Encoded Frame        : {full} ({len(full)} bits)",
            f" Code Rate R = k/n    : {len(data)}/{len(full)} = {len(data) / len(full):.4f}",
            " Caution: Standard Hamming (7,4) miscorrects 2-bit errors within a block.",
            "=" * 68,
        ]
    )
    return "\n".join(lines)


class Hamming74Algorithm(ErrorControlAlgorithm):
    """CRS receiver-isolated Hamming (7,4) implementation."""

    def __init__(self):
        self._config = AlgorithmConfig.from_dict("hamming74", {"n": 7, "k": 4})

    @property
    def algorithm_id(self) -> str:
        return "hamming74"

    @property
    def display_name(self) -> str:
        return "Hamming (7,4)"

    @property
    def config(self) -> AlgorithmConfig:
        return self._config

    @property
    def supports_correction(self) -> bool:
        return True

    @property
    def min_distance(self) -> int:
        return 3

    def encode(self, payload: str) -> EncodedFrame:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        padded, pad_count = pad_to_nibble_boundary(payload)
        encoded = hamming_encode(payload)
        num_blocks = len(padded) // 4

        # Map each logical payload bit index to its 0-based position in the 7-bit blocks:
        # D1 -> offset 2, D2 -> offset 4, D3 -> offset 5, D4 -> offset 6
        data_offsets = (2, 4, 5, 6)
        payload_positions: List[int] = []
        placed = 0
        for b in range(num_blocks):
            base = b * 7
            for off in data_offsets:
                if placed < len(payload):
                    payload_positions.append(base + off)
                    placed += 1

        return EncodedFrame(
            encoded_bits=encoded,
            algorithm_id=self.algorithm_id,
            original_payload_length=len(payload),
            padding_length=pad_count,
            redundancy_length=num_blocks * 3,
            negotiated_config=(("original_payload_length", len(payload)),),
            payload_bit_positions=tuple(payload_positions),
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

        if len(frame.received_bits) % 7 != 0:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=(
                    f"Hamming (7,4) frame length ({len(frame.received_bits)}) must be a multiple of 7."
                ),
            )

        orig_len = frame.config_dict().get("original_payload_length")
        try:
            corr_frame, decoded_payload, block_info = hamming_decode(
                frame.received_bits, original_payload_len=orig_len
            )
        except ValueError as exc:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=str(exc),
            )

        syndromes = tuple(b["syndrome_bin"] for b in block_info)
        attempted_positions = tuple(
            b["block_index"] * 7 + (b["error_position"] - 1)
            for b in block_info
            if b["error_position"] is not None
        )
        any_error = len(attempted_positions) > 0

        obs = (
            ("syndromes", syndromes),
            ("block_count", len(block_info)),
            ("corrected_frame", corr_frame),
            ("attempted_1based_per_block", tuple(b["error_position"] for b in block_info)),
        )

        if not any_error:
            return ReceiverResult(
                status=ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
                error_indicated=False,
                decoded_payload=decoded_payload,
                syndrome_or_check=",".join(syndromes),
                correction_attempted=False,
                observations=obs,
            )

        # Receiver reports CORRECTION_ATTEMPTED honestly; it CANNOT know whether
        # the correction succeeded or miscorrected a multi-bit error!
        return ReceiverResult(
            status=ReceiverStatus.CORRECTION_ATTEMPTED,
            error_indicated=True,
            decoded_payload=decoded_payload,
            syndrome_or_check=",".join(syndromes),
            correction_attempted=True,
            attempted_correction_positions=attempted_positions,
            observations=obs,
        )

    def trace(self, payload: str) -> Dict[str, Any]:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        padded, pad_count = pad_to_nibble_boundary(payload)
        nibbles = [padded[i : i + 4] for i in range(0, len(padded), 4)]
        blocks = []
        for idx, nib in enumerate(nibbles):
            cw = encode_74_block(nib)
            blocks.append({"block_index": idx, "nibble": nib, "codeword": cw})
        return {
            "algorithm": self.display_name,
            "payload": payload,
            "pad_count": pad_count,
            "blocks": blocks,
            "encoded_frame": "".join(b["codeword"] for b in blocks),
            "formatted_text": format_hamming_working(payload),
        }
