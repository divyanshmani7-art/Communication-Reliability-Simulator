"""Binary Representation, Conversion, and Input Validation Contracts.

Conventions (CRS Specification Section 12):
- Bit strings use MSB-first ordering within each byte/word.
- Multi-byte protocol fields use big-endian (network) byte order unless noted.
- Internal bit indexing is zero-based; 1-based positions are explicitly labeled
  in educational Hamming traces.
- Leading zeros are ALWAYS preserved.
- ASCII and UTF-8 text conversions are explicit; arbitrary Unicode is never
  silently coerced to ASCII.
- Padding is documented per algorithm and never removed by ambiguous trimming.
"""

from __future__ import annotations

import math
from typing import Iterable, List, Optional, Tuple

DEFAULT_MAX_PAYLOAD_BITS = 65536
DEFAULT_MAX_PAYLOAD_BYTES = 8192


def validate_binary_string(
    data: object,
    *,
    allow_empty: bool = False,
    max_bits: Optional[int] = DEFAULT_MAX_PAYLOAD_BITS,
    field_name: str = "data",
) -> str:
    """Validate that `data` is a binary digit string preserving leading zeros.

    Raises:
        TypeError: If `data` is not a `str`.
        ValueError: If `data` is empty (when disallowed), contains non-binary
            characters, or exceeds `max_bits`.
    """
    if not isinstance(data, str):
        raise TypeError(f"{field_name} must be a binary string (str), got {type(data).__name__}.")
    if not allow_empty and len(data) == 0:
        raise ValueError(f"{field_name} must not be empty.")
    if max_bits is not None and len(data) > max_bits:
        raise ValueError(
            f"{field_name} length ({len(data)} bits) exceeds configured maximum ({max_bits} bits)."
        )
    invalid_chars = {ch for ch in data if ch not in ("0", "1")}
    if invalid_chars:
        bad_preview = ", ".join(repr(c) for c in sorted(invalid_chars)[:5])
        raise ValueError(f"{field_name} must contain only '0' and '1'; found invalid characters: {bad_preview}.")
    return data


def validate_bytes(
    data: object,
    *,
    allow_empty: bool = False,
    max_bytes: Optional[int] = DEFAULT_MAX_PAYLOAD_BYTES,
    field_name: str = "data",
) -> bytes:
    """Validate byte-oriented input and return immutable `bytes`."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"{field_name} must be bytes or bytearray, got {type(data).__name__}.")
    raw = bytes(data)
    if not allow_empty and len(raw) == 0:
        raise ValueError(f"{field_name} must not be empty.")
    if max_bytes is not None and len(raw) > max_bytes:
        raise ValueError(
            f"{field_name} length ({len(raw)} bytes) exceeds configured maximum ({max_bytes} bytes)."
        )
    return raw


def ascii_to_bits(text: str, *, max_bits: Optional[int] = DEFAULT_MAX_PAYLOAD_BITS) -> str:
    """Convert strict 7-bit ASCII text to 8-bit big-endian binary string.

    Rejects non-ASCII Unicode characters instead of silently misencoding them.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}.")
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(
            "Input contains non-ASCII Unicode characters; use explicit UTF-8 mode instead of ASCII."
        ) from exc
    bits = bytes_to_bits(raw)
    if max_bits is not None and len(bits) > max_bits:
        raise ValueError(f"Encoded ASCII payload ({len(bits)} bits) exceeds maximum ({max_bits} bits).")
    return bits


def utf8_to_bits(text: str, *, max_bits: Optional[int] = DEFAULT_MAX_PAYLOAD_BITS) -> str:
    """Convert Unicode text to MSB-first binary string using explicit UTF-8 encoding."""
    if not isinstance(text, str):
        raise TypeError(f"text must be str, got {type(text).__name__}.")
    raw = text.encode("utf-8")
    bits = bytes_to_bits(raw)
    if max_bits is not None and len(bits) > max_bits:
        raise ValueError(f"Encoded UTF-8 payload ({len(bits)} bits) exceeds maximum ({max_bits} bits).")
    return bits


def bytes_to_bits(data: bytes) -> str:
    """Convert bytes to MSB-first binary string preserving all leading zeros."""
    raw = validate_bytes(data, allow_empty=True, max_bytes=None)
    return "".join(f"{b:08b}" for b in raw)


def bits_to_bytes(bits: str, *, pad_right: bool = False) -> Tuple[bytes, int]:
    """Convert MSB-first binary string to bytes.

    Args:
        bits: Binary digit string.
        pad_right: If False (default), requires `len(bits) % 8 == 0`.
            If True, appends trailing '0' bits to reach an 8-bit boundary and
            returns the exact number of padding bits added.

    Returns:
        (raw_bytes, pad_bits_added)
    """
    validate_binary_string(bits, allow_empty=True, max_bits=None, field_name="bits")
    if len(bits) == 0:
        return b"", 0
    rem = len(bits) % 8
    pad_bits = 0
    working = bits
    if rem != 0:
        if not pad_right:
            raise ValueError(
                f"Bit string length ({len(bits)}) must be a multiple of 8 when pad_right=False."
            )
        pad_bits = 8 - rem
        working = bits + ("0" * pad_bits)
    out = bytes(int(working[i : i + 8], 2) for i in range(0, len(working), 8))
    return out, pad_bits


def validate_probability(value: object, field_name: str = "probability") -> float:
    """Validate that `value` is a finite probability in [0.0, 1.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{field_name} must be a real number, got {type(value).__name__}.")
    p = float(value)
    if math.isnan(p) or math.isinf(p) or p < 0.0 or p > 1.0:
        raise ValueError(f"{field_name} must be in [0.0, 1.0], got {value}.")
    return p


def validate_positive_int(
    value: object,
    field_name: str = "value",
    *,
    min_val: int = 1,
    max_val: Optional[int] = None,
) -> int:
    """Validate integer parameter within [min_val, max_val]."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field_name} must be an integer, got {type(value).__name__}.")
    if value < min_val:
        raise ValueError(f"{field_name} must be >= {min_val}, got {value}.")
    if max_val is not None and value > max_val:
        raise ValueError(f"{field_name} must be <= {max_val}, got {value}.")
    return value


def validate_bit_positions(
    positions: Iterable[int],
    frame_length: int,
    *,
    allow_duplicates: bool = False,
    field_name: str = "positions",
) -> Tuple[int, ...]:
    """Validate zero-based bit indices against `frame_length`.

    Rejects out-of-range indices and (by default) duplicate positions so a
    requested corruption weight is never silently altered by double-flipping.
    """
    validate_positive_int(frame_length, "frame_length", min_val=0)
    parsed: List[int] = []
    seen = set()
    for pos in positions:
        if isinstance(pos, bool) or not isinstance(pos, int):
            raise TypeError(f"Every index in {field_name} must be an int, got {type(pos).__name__}.")
        if pos < 0 or pos >= frame_length:
            raise ValueError(
                f"Bit index {pos} out of range for frame of length {frame_length} (valid: 0..{frame_length - 1})."
            )
        if not allow_duplicates and pos in seen:
            raise ValueError(f"Duplicate bit position {pos} is not permitted in {field_name}.")
        seen.add(pos)
        parsed.append(pos)
    return tuple(sorted(parsed))


def validate_crc_generator(generator: str) -> str:
    """Validate an educational GF(2) CRC generator polynomial bit string.

    Requires:
    - Binary string of length >= 2 (degree >= 1).
    - Nonzero leading coefficient (MSB == '1').
    - Nonzero constant term (LSB == '1') for supported nontrivial generators.
    """
    validate_binary_string(generator, allow_empty=False, max_bits=129, field_name="generator")
    if len(generator) < 2:
        raise ValueError("CRC generator polynomial must have degree >= 1 (at least 2 bits).")
    if generator[0] != "1":
        raise ValueError(f"CRC generator polynomial must have a nonzero leading coefficient ('1'), got '{generator}'.")
    if generator[-1] != "1":
        raise ValueError(f"CRC generator polynomial must have a nonzero constant coefficient ('1'), got '{generator}'.")
    return generator
