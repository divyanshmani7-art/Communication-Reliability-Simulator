"""Extended Hamming (8,4) SECDED (Single-Error-Correcting, Double-Error-Detecting).

Mathematical Properties (CRS Specification Section 21):
- Preserves the exact 7-bit Hamming (7,4) layout at 1-based positions 1..7:
    1:P1, 2:P2, 3:D1, 4:P4, 5:D2, 6:D3, 7:D4
- Appends overall even parity bit P8 at 1-based position 8:
    P8 = b1 ^ b2 ^ b3 ^ b4 ^ b5 ^ b6 ^ b7
- Minimum Hamming distance: d_min = 4.
- SECDED Decision Table (per 8-bit codeword):
    | Syndrome (S) | Overall Parity Mismatch (P) | Receiver Action                        |
    |--------------|-----------------------------|----------------------------------------|
    | S == 0       | P == 0 (No)                 | Accept without correction              |
    | S != 0       | P == 1 (Yes)                | Correct indicated Hamming bit (1..7)   |
    | S == 0       | P == 1 (Yes)                | Correct overall parity bit (pos 8)     |
    | S != 0       | P == 0 (No)                 | Reject as detected uncorrectable error |
- Guarantees:
    * 0-bit errors: always accepted cleanly.
    * 1-bit errors (any of positions 1..8): always uniquely corrected.
    * 2-bit errors (any pair of positions): always rejected without attempting correction.
- Limitations:
    * Higher-weight errors (3+ bits) may still cause miscorrection or undetected corruption;
      SECDED does NOT guarantee detection of arbitrary triple-bit or higher-weight errors.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from algorithms.base import ErrorControlAlgorithm
from algorithms.hamming import encode_74_block, pad_to_nibble_boundary
from core.models import (
    AlgorithmConfig,
    EncodedFrame,
    ReceiverResult,
    ReceiverStatus,
    TransmittedFrame,
)
from core.validation import validate_binary_string


def encode_secded_block(nibble: str) -> str:
    """Encode a 4-bit nibble into an 8-bit Extended Hamming (8,4) SECDED codeword."""
    cw7 = encode_74_block(nibble)
    overall_parity = "0" if cw7.count("1") % 2 == 0 else "1"
    return cw7 + overall_parity


def decode_secded_block(block: str) -> Tuple[Optional[str], Optional[str], Dict[str, Any]]:
    """Decode an 8-bit SECDED codeword using the exact SECDED decision table.

    Returns:
        (corrected_8bit_block_or_None, extracted_4bit_nibble_or_None, diagnostic_dict)
    """
    validate_binary_string(block, allow_empty=False, field_name="block")
    if len(block) != 8:
        raise ValueError(f"SECDED block must be exactly 8 binary bits, got length {len(block)}.")

    bits = [int(c) for c in block]
    b1, b2, b3, b4, b5, b6, b7, b8 = bits

    s1 = b1 ^ b3 ^ b5 ^ b7
    s2 = b2 ^ b3 ^ b6 ^ b7
    s4 = b4 ^ b5 ^ b6 ^ b7
    syndrome_int = s1 + (2 * s2) + (4 * s4)
    syndrome_bin = f"{s4}{s2}{s1}"

    overall_parity_mismatch = (sum(bits) % 2) != 0

    corrected_bits = list(bits)
    action: str
    status: ReceiverStatus
    corrected_pos_1based: Optional[int] = None
    extracted_data: Optional[str]
    corrected_block_str: Optional[str]

    if syndrome_int == 0 and not overall_parity_mismatch:
        action = "accept_clean"
        status = ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED
        corrected_block_str = block
        extracted_data = f"{bits[2]}{bits[4]}{bits[5]}{bits[6]}"
    elif syndrome_int != 0 and overall_parity_mismatch:
        action = "correct_hamming_bit"
        status = ReceiverStatus.CORRECTION_ATTEMPTED
        corrected_pos_1based = syndrome_int
        corrected_bits[syndrome_int - 1] ^= 1
        corrected_block_str = "".join(str(b) for b in corrected_bits)
        extracted_data = f"{corrected_bits[2]}{corrected_bits[4]}{corrected_bits[5]}{corrected_bits[6]}"
    elif syndrome_int == 0 and overall_parity_mismatch:
        action = "correct_overall_parity_bit"
        status = ReceiverStatus.CORRECTION_ATTEMPTED
        corrected_pos_1based = 8
        corrected_bits[7] ^= 1
        corrected_block_str = "".join(str(b) for b in corrected_bits)
        extracted_data = f"{corrected_bits[2]}{corrected_bits[4]}{corrected_bits[5]}{corrected_bits[6]}"
    else:
        # syndrome_int != 0 and not overall_parity_mismatch -> detected uncorrectable (e.g., 2-bit error)
        action = "reject_uncorrectable"
        status = ReceiverStatus.REJECTED_UNCORRECTABLE
        corrected_block_str = None
        extracted_data = None

    diag = {
        "received_block": block,
        "s1": s1,
        "s2": s2,
        "s4": s4,
        "syndrome_bin": syndrome_bin,
        "syndrome_int": syndrome_int,
        "overall_parity_mismatch": overall_parity_mismatch,
        "decision_action": action,
        "status": status.value,
        "error_detected": status != ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
        "correction_attempted": status == ReceiverStatus.CORRECTION_ATTEMPTED,
        "uncorrectable_detected": status == ReceiverStatus.REJECTED_UNCORRECTABLE,
        "corrected_position_1based": corrected_pos_1based,
        "corrected_block": corrected_block_str,
        "extracted_data": extracted_data,
    }
    return corrected_block_str, extracted_data, diag


def secded_encode(data_bits: str) -> str:
    """Encode a binary payload into concatenated 8-bit Extended Hamming (8,4) codewords."""
    padded, _ = pad_to_nibble_boundary(data_bits)
    nibbles = [padded[i : i + 4] for i in range(0, len(padded), 4)]
    return "".join(encode_secded_block(n) for n in nibbles)


def secded_decode(
    received_bits: str,
    original_payload_len: Optional[int] = None,
) -> Tuple[Optional[str], Optional[str], List[Dict[str, Any]]]:
    """Decode concatenated 8-bit SECDED blocks.

    If ANY block is rejected as uncorrectable, returns (None, None, block_info).
    """
    validate_binary_string(received_bits, allow_empty=False, field_name="received_bits")
    if len(received_bits) % 8 != 0:
        raise ValueError(
            f"Received bitstring length ({len(received_bits)}) must be a multiple of 8 for SECDED (8,4)."
        )

    num_blocks = len(received_bits) // 8
    corrected_blocks: List[str] = []
    extracted_nibbles: List[str] = []
    block_info: List[Dict[str, Any]] = []
    any_uncorrectable = False

    for i in range(num_blocks):
        blk = received_bits[i * 8 : (i + 1) * 8]
        corr_blk, nib, diag = decode_secded_block(blk)
        diag["block_index"] = i
        block_info.append(diag)
        if corr_blk is None or nib is None:
            any_uncorrectable = True
        else:
            corrected_blocks.append(corr_blk)
            extracted_nibbles.append(nib)

    if any_uncorrectable:
        return None, None, block_info

    full_corrected = "".join(corrected_blocks)
    full_data = "".join(extracted_nibbles)
    if original_payload_len is not None:
        if original_payload_len < 0 or original_payload_len > len(full_data):
            raise ValueError(
                f"original_payload_len ({original_payload_len}) out of range for {len(full_data)} decoded bits."
            )
        full_data = full_data[:original_payload_len]

    return full_corrected, full_data, block_info


def format_secded_working(data: str) -> str:
    """Format step-by-step Extended Hamming (8,4) SECDED encoding trace."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    padded, pad_count = pad_to_nibble_boundary(data)
    nibbles = [padded[i : i + 4] for i in range(0, len(padded), 4)]

    lines = [
        "=" * 70,
        " EXTENDED HAMMING (8,4) SECDED (d_min = 4, SEC + DED)",
        "=" * 70,
        f" Original Payload     : {data} ({len(data)} bits)",
        f" Trailing Zero Pad    : {pad_count} bit(s) -> Padded: {padded}",
        " 1-Based Positions    : [1:P1, 2:P2, 3:D1, 4:P4, 5:D2, 6:D3, 7:D4, 8:P8]",
        " Overall Parity Bit   : P8 = P1^P2^D1^P4^D2^D3^D4 (even parity over 8 bits)",
        "-" * 70,
    ]
    encoded_blocks: List[str] = []
    for idx, nib in enumerate(nibbles):
        cw7 = encode_74_block(nib)
        cw8 = encode_secded_block(nib)
        encoded_blocks.append(cw8)
        lines.append(
            f" Block {idx + 1}: Nibble={nib} -> Hamming(7,4)={cw7}, P8={cw8[7]} -> SECDED={cw8}"
        )

    full = "".join(encoded_blocks)
    lines.extend(
        [
            "-" * 70,
            f" Encoded Frame        : {full} ({len(full)} bits)",
            f" Code Rate R = k/n    : {len(data)}/{len(full)} = {len(data) / len(full):.4f}",
            " SECDED Decision Table:",
            "   S=0, P_err=0 -> Accept | S!=0, P_err=1 -> Correct bit S (1..7)",
            "   S=0, P_err=1 -> Correct P8 (pos 8) | S!=0, P_err=0 -> Reject Uncorrectable",
            "=" * 70,
        ]
    )
    return "\n".join(lines)


class SECDEDAlgorithm(ErrorControlAlgorithm):
    """CRS receiver-isolated Extended Hamming (8,4) SECDED implementation."""

    def __init__(self):
        self._config = AlgorithmConfig.from_dict("secded", {"n": 8, "k": 4})

    @property
    def algorithm_id(self) -> str:
        return "secded"

    @property
    def display_name(self) -> str:
        return "Extended Hamming (8,4) SECDED"

    @property
    def config(self) -> AlgorithmConfig:
        return self._config

    @property
    def supports_correction(self) -> bool:
        return True

    @property
    def min_distance(self) -> int:
        return 4

    def encode(self, payload: str) -> EncodedFrame:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        padded, pad_count = pad_to_nibble_boundary(payload)
        encoded = secded_encode(payload)
        num_blocks = len(padded) // 4

        data_offsets = (2, 4, 5, 6)
        payload_positions: List[int] = []
        placed = 0
        for b in range(num_blocks):
            base = b * 8
            for off in data_offsets:
                if placed < len(payload):
                    payload_positions.append(base + off)
                    placed += 1

        return EncodedFrame(
            encoded_bits=encoded,
            algorithm_id=self.algorithm_id,
            original_payload_length=len(payload),
            padding_length=pad_count,
            redundancy_length=num_blocks * 4,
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

        if len(frame.received_bits) % 8 != 0:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=(
                    f"SECDED (8,4) frame length ({len(frame.received_bits)}) must be a multiple of 8."
                ),
            )

        orig_len = frame.config_dict().get("original_payload_length")
        try:
            corr_frame, decoded_payload, block_info = secded_decode(
                frame.received_bits, original_payload_len=orig_len
            )
        except ValueError as exc:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=str(exc),
            )

        syndromes = tuple(
            f"{b['syndrome_bin']}/P{int(b['overall_parity_mismatch'])}" for b in block_info
        )
        uncorrectable_blocks = tuple(
            b["block_index"] for b in block_info if b["uncorrectable_detected"]
        )
        attempted_positions = tuple(
            b["block_index"] * 8 + (b["corrected_position_1based"] - 1)
            for b in block_info
            if b["corrected_position_1based"] is not None
        )

        obs = (
            ("syndromes", syndromes),
            ("block_count", len(block_info)),
            ("uncorrectable_blocks", uncorrectable_blocks),
            ("decisions", tuple(b["decision_action"] for b in block_info)),
        )

        if uncorrectable_blocks:
            return ReceiverResult(
                status=ReceiverStatus.REJECTED_UNCORRECTABLE,
                error_indicated=True,
                decoded_payload=None,
                syndrome_or_check=",".join(syndromes),
                correction_attempted=False,
                observations=obs,
                failure_reason=(
                    f"SECDED detected uncorrectable (e.g., double-bit) error in block(s) {list(uncorrectable_blocks)}."
                ),
            )

        if attempted_positions:
            return ReceiverResult(
                status=ReceiverStatus.CORRECTION_ATTEMPTED,
                error_indicated=True,
                decoded_payload=decoded_payload,
                syndrome_or_check=",".join(syndromes),
                correction_attempted=True,
                attempted_correction_positions=attempted_positions,
                observations=obs,
            )

        return ReceiverResult(
            status=ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
            error_indicated=False,
            decoded_payload=decoded_payload,
            syndrome_or_check=",".join(syndromes),
            correction_attempted=False,
            observations=obs,
        )

    def trace(self, payload: str) -> Dict[str, Any]:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        padded, pad_count = pad_to_nibble_boundary(payload)
        nibbles = [padded[i : i + 4] for i in range(0, len(padded), 4)]
        blocks = [
            {"block_index": idx, "nibble": nib, "codeword": encode_secded_block(nib)}
            for idx, nib in enumerate(nibbles)
        ]
        return {
            "algorithm": self.display_name,
            "payload": payload,
            "pad_count": pad_count,
            "blocks": blocks,
            "encoded_frame": "".join(b["codeword"] for b in blocks),
            "formatted_text": format_secded_working(payload),
        }
