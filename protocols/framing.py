"""Documented Educational Frame Format for CRS Protocol Simulation.

Disclaimer (CRS Specification Section 26):
This is an educational simulation frame format designed to study framing,
header corruption exposure, and error-control protection. It is NOT Ethernet,
TCP, HDLC, or any standardized production wire protocol.

Header Layout (24 bits, big-endian / MSB-first):
- Bits [0:4]   (4 bits)  : `version`        (0b0001 = v1)
- Bits [4:6]   (2 bits)  : `frame_type`     (0b00 = DATA, 0b01 = ACK)
- Bits [6:7]   (1 bit)   : `seq_num`        (0 or 1 alternating bit)
- Bits [7:8]   (1 bit)   : `reserved`       (must be 0)
- Bits [8:24]  (16 bits) : `payload_length` (bit length of payload, 0..8192)
- Bits [24:24+L]         : `payload`        (L bits; 0 bits for ACK frames)

Protection Coverage:
The ENTIRE header + payload bit sequence is encoded by the selected
`ErrorControlAlgorithm` (e.g., CRC-16, CRC-32, CRC-8, SECDED). Consequently,
header fields are transmitted over the simulated channel and subject to
corruption; bounded parsing rejects corrupted/malformed lengths safely.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Tuple

from algorithms.base import ErrorControlAlgorithm
from core.models import EncodedFrame, ReceiverResult, ReceiverStatus, TransmittedFrame
from core.validation import validate_binary_string, validate_positive_int

FRAME_FORMAT_VERSION = 1
HEADER_BITS = 24
MAX_FRAME_PAYLOAD_BITS = 8192


class FrameType(IntEnum):
    DATA = 0
    ACK = 1


@dataclass(frozen=True)
class EducationalFrame:
    """Decoded educational protocol frame structure."""

    version: int
    frame_type: FrameType
    seq_num: int
    payload_length: int
    payload: str
    reserved: int = 0


def serialize_frame_body(frame: EducationalFrame) -> str:
    """Serialize header + payload into an MSB-first binary string prior to error-control encoding."""
    if frame.version != FRAME_FORMAT_VERSION:
        raise ValueError(f"Unsupported frame version {frame.version}.")
    if frame.seq_num not in (0, 1):
        raise ValueError(f"Alternating-bit seq_num must be 0 or 1, got {frame.seq_num}.")
    validate_binary_string(
        frame.payload,
        allow_empty=(frame.frame_type == FrameType.ACK),
        max_bits=MAX_FRAME_PAYLOAD_BITS,
        field_name="payload",
    )
    if len(frame.payload) != frame.payload_length:
        raise ValueError(
            f"payload_length ({frame.payload_length}) does not match len(payload) ({len(frame.payload)})."
        )

    header = (
        f"{frame.version:04b}"
        f"{int(frame.frame_type):02b}"
        f"{frame.seq_num:01b}"
        f"{frame.reserved & 1:01b}"
        f"{frame.payload_length:016b}"
    )
    return header + frame.payload


def parse_frame_body(body_bits: str) -> Tuple[Optional[EducationalFrame], Optional[str]]:
    """Bounded parser for decoded header + payload bits.

    Never allocates unbounded buffers from a corrupted `payload_length` field.
    """
    try:
        validate_binary_string(body_bits, allow_empty=False, max_bits=HEADER_BITS + MAX_FRAME_PAYLOAD_BITS + 64)
    except (TypeError, ValueError) as exc:
        return None, f"Invalid binary frame body: {exc}"

    if len(body_bits) < HEADER_BITS:
        return None, f"Frame body shorter than {HEADER_BITS}-bit header (got {len(body_bits)} bits)."

    version = int(body_bits[0:4], 2)
    raw_type = int(body_bits[4:6], 2)
    seq_num = int(body_bits[6:7], 2)
    reserved = int(body_bits[7:8], 2)
    payload_len = int(body_bits[8:24], 2)

    if version != FRAME_FORMAT_VERSION:
        return None, f"Unsupported or corrupted frame version: {version} (expected {FRAME_FORMAT_VERSION})."
    if raw_type not in (FrameType.DATA, FrameType.ACK):
        return None, f"Invalid or corrupted frame_type: {raw_type}."
    if reserved != 0:
        return None, f"Non-zero reserved header bit ({reserved}) indicates header corruption."
    if payload_len > MAX_FRAME_PAYLOAD_BITS:
        return None, f"Header payload_length ({payload_len}) exceeds bounded maximum ({MAX_FRAME_PAYLOAD_BITS})."

    available = len(body_bits) - HEADER_BITS
    if payload_len > available:
        return None, (
            f"Truncated or corrupted header payload_length ({payload_len}) > available bits ({available})."
        )
    # Reject trailing extra non-padding mismatch when exact decoded length is known
    if payload_len != available:
        return None, (
            f"Header payload_length ({payload_len}) does not match decoded body payload bits ({available})."
        )

    payload = body_bits[HEADER_BITS : HEADER_BITS + payload_len]
    return (
        EducationalFrame(
            version=version,
            frame_type=FrameType(raw_type),
            seq_num=seq_num,
            payload_length=payload_len,
            payload=payload,
            reserved=reserved,
        ),
        None,
    )


def encode_protocol_frame(
    frame: EducationalFrame,
    algorithm: ErrorControlAlgorithm,
) -> EncodedFrame:
    """Serialize header + payload and encode the complete frame with `algorithm`."""
    body_bits = serialize_frame_body(frame)
    return algorithm.encode(body_bits)


def decode_protocol_frame(
    received_bits: str,
    algorithm: ErrorControlAlgorithm,
    negotiated_config: Tuple[Tuple[str, object], ...] = (),
) -> Tuple[Optional[EducationalFrame], ReceiverResult, Optional[str]]:
    """Decode an isolated received wire frame using `algorithm`, then parse bounded header."""
    tx_frame = TransmittedFrame(
        received_bits=received_bits,
        algorithm_id=algorithm.algorithm_id,
        negotiated_config=negotiated_config,
        frame_format_version=str(FRAME_FORMAT_VERSION),
    )
    rx_result = algorithm.decode(tx_frame)
    if not rx_result.accepted or rx_result.decoded_payload is None:
        return None, rx_result, rx_result.failure_reason or rx_result.status.value

    parsed, parse_err = parse_frame_body(rx_result.decoded_payload)
    if parse_err is not None or parsed is None:
        invalid_rx = ReceiverResult(
            status=ReceiverStatus.INVALID_FRAME,
            error_indicated=True,
            decoded_payload=None,
            syndrome_or_check=rx_result.syndrome_or_check,
            correction_attempted=rx_result.correction_attempted,
            attempted_correction_positions=rx_result.attempted_correction_positions,
            observations=rx_result.observations,
            failure_reason=parse_err,
        )
        return None, invalid_rx, parse_err

    return parsed, rx_result, None
