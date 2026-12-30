"""Cyclic Redundancy Check (CRC) — Educational GF(2) and Standardized Parameterized Engines.

Maintains a strict architectural separation (CRS Specification Sections 17 & 18):
1. Educational CRC (`EducationalCRCAlgorithm`, `modulo2_divide`, `crc_encode`, `crc_check`):
   - Operates transparently on binary strings over GF(2).
   - Appends r = deg(G) zero bits, computes remainder, appends remainder.
   - Verifies received codeword by dividing by G(x); clean codeword yields all-zero remainder.
   - Exposes step-by-step XOR division trace.

2. Standardized CRC (`StandardCRCParams`, `StandardCRCAlgorithm`, `crc_bitwise`, `crc_table_driven`):
   - Byte-oriented parameterized engine supporting Width, Poly, Init, RefIn, RefOut, XorOut,
     Check (on ASCII b"123456789"), and Residue.
   - Mandatory presets:
     * CRC-8/SMBUS:                 width=8,  poly=0x07,       init=0x00,       refin=F, refout=F, xorout=0x00,       check=0xF4
     * CRC-16/IBM-3740 (CCITT-FALSE): width=16, poly=0x1021,     init=0xFFFF,     refin=F, refout=F, xorout=0x0000,     check=0x29B1
     * CRC-32/ISO-HDLC:             width=32, poly=0x04C11DB7, init=0xFFFFFFFF, refin=T, refout=T, xorout=0xFFFFFFFF, check=0xCBF43926
   - Note: Not every standardized CRC codeword produces an all-zero register residue when
     Init or XorOut are nonzero (e.g., CRC-32/ISO-HDLC has residue 0xDEBB20E3 before XorOut).
   - CRC is NOT cryptographic authentication.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from algorithms.base import ErrorControlAlgorithm
from core.models import (
    AlgorithmConfig,
    EncodedFrame,
    ReceiverResult,
    ReceiverStatus,
    TransmittedFrame,
)
from core.validation import (
    bits_to_bytes,
    bytes_to_bits,
    validate_binary_string,
    validate_bytes,
    validate_crc_generator,
)

# ======================================================================
# EDUCATIONAL GF(2) CRC POLYNOMIALS & BIT-STRING ENGINE
# ======================================================================

CRC_POLYNOMIALS: Dict[str, Dict[str, str]] = {
    "CRC-4-ITU": {
        "generator": "10011",
        "polynomial": "x^4 + x + 1",
        "standard": "Educational / ITU-T G.704 (non-reflected GF(2) poly)",
    },
    "CRC-8": {
        "generator": "100000111",
        "polynomial": "x^8 + x^2 + x + 1",
        "standard": "Educational GF(2) poly (same poly as SMBus; Init=0, XorOut=0)",
    },
    "CRC-16-CCITT": {
        "generator": "10001000000100001",
        "polynomial": "x^16 + x^12 + x^5 + 1",
        "standard": "Educational GF(2) poly (Init=0; differs from standardized Init=0xFFFF)",
    },
    "CRC-16-ANSI": {
        "generator": "11000000000000101",
        "polynomial": "x^16 + x^15 + x^2 + 1",
        "standard": "Educational GF(2) poly (x^16 + x^15 + x^2 + 1)",
    },
    "CRC-32": {
        "generator": "100000100110000010001110110110111",
        "polynomial": "x^32 + x^26 + x^23 + x^22 + x^16 + x^12 + x^11 + x^10 + x^8 + x^7 + x^5 + x^4 + x^2 + x + 1",
        "standard": "Educational GF(2) poly (Init=0, Ref=False; differs from ISO-HDLC)",
    },
}


def resolve_generator(gen_or_name: str) -> str:
    """Resolve an educational CRC generator preset name or validate a binary generator string."""
    if not isinstance(gen_or_name, str) or not gen_or_name.strip():
        raise ValueError("CRC generator must be a non-empty preset name or binary string.")
    raw = gen_or_name.strip()
    gen_upper = raw.upper()
    if gen_upper in CRC_POLYNOMIALS:
        return CRC_POLYNOMIALS[gen_upper]["generator"]
    for key, val in CRC_POLYNOMIALS.items():
        if key.replace("-", "").upper() == gen_upper.replace("-", ""):
            return val["generator"]
    return validate_crc_generator(raw)


def generator_has_x_plus_1_factor(generator: str) -> bool:
    """Return True iff (x + 1) divides G(x) over GF(2), i.e., G(1) == 0 (even number of 1s)."""
    gen = resolve_generator(generator)
    return gen.count("1") % 2 == 0


def modulo2_divide(
    dividend: str,
    generator: str,
    track_steps: bool = False,
) -> Tuple[str, str, List[Dict[str, Any]]]:
    """Perform transparent modulo-2 polynomial division over GF(2)."""
    validate_binary_string(dividend, allow_empty=False, field_name="dividend")
    gen = resolve_generator(generator)
    g_len = len(gen)
    degree = g_len - 1
    if len(dividend) < g_len:
        raise ValueError(
            f"Dividend length ({len(dividend)}) must be >= generator length ({g_len})."
        )

    working = list(dividend)
    quotient_bits: List[str] = []
    steps: List[Dict[str, Any]] = []
    steps_count = len(dividend) - degree

    for i in range(steps_count):
        if working[i] == "1":
            quotient_bits.append("1")
            prev_chunk = "".join(working[i : i + g_len])
            for j in range(g_len):
                working[i + j] = "0" if working[i + j] == gen[j] else "1"
            if track_steps:
                steps.append(
                    {
                        "index": i,
                        "quotient_bit": "1",
                        "before_xor": prev_chunk,
                        "generator": gen,
                        "after_xor": "".join(working[i : i + g_len]),
                    }
                )
        else:
            quotient_bits.append("0")
            if track_steps:
                chunk = "".join(working[i : i + g_len])
                steps.append(
                    {
                        "index": i,
                        "quotient_bit": "0",
                        "before_xor": chunk,
                        "generator": "0" * g_len,
                        "after_xor": chunk,
                    }
                )

    quotient = "".join(quotient_bits)
    remainder = "".join(working[-degree:]) if degree > 0 else ""
    return quotient, remainder, steps


def crc_encode(data: str, generator: str = "100000111") -> str:
    """Encode binary payload using educational GF(2) CRC polynomial division.

    Reference vector (Specification Section 17):
        Payload='1101011011', Generator='10011' (deg 4)
        -> Remainder='1110', Encoded='11010110111110'
    """
    validate_binary_string(data, allow_empty=False, field_name="data")
    gen = resolve_generator(generator)
    degree = len(gen) - 1
    padded_data = data + ("0" * degree)
    _, remainder, _ = modulo2_divide(padded_data, gen, track_steps=False)
    return data + remainder


def crc_check(frame: str, generator: str = "100000111") -> bool:
    """Verify received frame by dividing by educational GF(2) generator G(x)."""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    gen = resolve_generator(generator)
    degree = len(gen) - 1
    if len(frame) < len(gen):
        return False
    _, remainder, _ = modulo2_divide(frame, gen, track_steps=False)
    return remainder == ("0" * degree)


def crc_check_detailed(
    frame: str,
    generator: str = "100000111",
    include_steps: bool = False,
) -> Tuple[bool, Dict[str, Any]]:
    """Detailed educational CRC verification with optional XOR division trace."""
    validate_binary_string(frame, allow_empty=False, field_name="frame")
    gen = resolve_generator(generator)
    degree = len(gen) - 1
    if len(frame) < len(gen):
        return False, {
            "is_valid": False,
            "error": f"Frame length ({len(frame)}) is shorter than generator length ({len(gen)}).",
        }

    quotient, remainder, steps = modulo2_divide(frame, gen, track_steps=include_steps)
    is_valid = remainder == ("0" * degree)
    data_payload = frame[:-degree] if degree > 0 else frame
    received_crc = frame[-degree:] if degree > 0 else ""

    details = {
        "generator": gen,
        "degree": degree,
        "has_x_plus_1_factor": generator_has_x_plus_1_factor(gen),
        "received_data": data_payload,
        "received_crc": received_crc,
        "syndrome_remainder": remainder,
        "is_valid": is_valid,
        "quotient": quotient,
        "division_steps": steps if include_steps else [],
    }
    return is_valid, details


def format_crc_working(data: str, generator: str = "100000111") -> str:
    """Format step-by-step educational GF(2) CRC division trace."""
    validate_binary_string(data, allow_empty=False, field_name="data")
    gen = resolve_generator(generator)
    degree = len(gen) - 1
    padded_data = data + ("0" * degree)
    quotient, remainder, steps = modulo2_divide(padded_data, gen, track_steps=True)

    lines = [
        "=" * 64,
        " EDUCATIONAL CRC (GF(2) POLYNOMIAL DIVISION)",
        "=" * 64,
        f" Original Payload     : {data} ({len(data)} bits)",
        f" Generator G(x)       : {gen} (Degree r = {degree})",
        f" (x + 1) | G(x)       : {'Yes (detects all odd-weight errors)' if generator_has_x_plus_1_factor(gen) else 'No'}",
        f" Appended Dividend    : {padded_data} (Payload + {degree} zero bits)",
        "-" * 64,
        " Modulo-2 Division Steps (XOR without borrow):",
    ]
    for s in steps:
        lines.append(
            f"  Step {s['index'] + 1:<2}: Window={s['before_xor']} | Q={s['quotient_bit']} "
            f"| XOR {s['generator']} -> {s['after_xor']}"
        )
    lines.extend(
        [
            "-" * 64,
            f" Quotient             : {quotient}",
            f" Remainder (FCS)      : {remainder} ({len(remainder)} bits)",
            f" Encoded Codeword     : {data} | {remainder} -> {data + remainder}",
            " Note: CRC provides accidental-error detection, NOT cryptographic authentication.",
            "=" * 64,
        ]
    )
    return "\n".join(lines)


class EducationalCRCAlgorithm(ErrorControlAlgorithm):
    """CRS typed implementation of Educational GF(2) CRC (bit-string division)."""

    def __init__(self, generator: str = "100000111"):
        self._generator = resolve_generator(generator)
        self._degree = len(self._generator) - 1
        self._config = AlgorithmConfig.from_dict(
            "crc_edu", {"generator": self._generator, "degree": self._degree}
        )

    @property
    def algorithm_id(self) -> str:
        return "crc_edu"

    @property
    def display_name(self) -> str:
        for name, info in CRC_POLYNOMIALS.items():
            if info["generator"] == self._generator:
                return f"Educational {name} (GF(2))"
        return f"Educational CRC-{self._degree} ({self._generator})"

    @property
    def config(self) -> AlgorithmConfig:
        return self._config

    def encode(self, payload: str) -> EncodedFrame:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        encoded = crc_encode(payload, generator=self._generator)
        return EncodedFrame(
            encoded_bits=encoded,
            algorithm_id=self.algorithm_id,
            original_payload_length=len(payload),
            padding_length=0,
            redundancy_length=self._degree,
            negotiated_config=(("generator", self._generator),),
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
        gen = str(frame.config_dict().get("generator", self._generator))
        is_valid, details = crc_check_detailed(frame.received_bits, generator=gen, include_steps=False)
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
                decoded_payload=details["received_data"],
                syndrome_or_check=details["syndrome_remainder"],
                observations=(
                    ("generator", details["generator"]),
                    ("degree", details["degree"]),
                    ("received_crc", details["received_crc"]),
                ),
            )
        return ReceiverResult(
            status=ReceiverStatus.REJECTED_ERROR_DETECTED,
            error_indicated=True,
            decoded_payload=None,
            syndrome_or_check=details["syndrome_remainder"],
            observations=(
                ("generator", details["generator"]),
                ("degree", details["degree"]),
                ("received_crc", details["received_crc"]),
            ),
            failure_reason=f"Non-zero GF(2) CRC remainder: '{details['syndrome_remainder']}'.",
        )

    def trace(self, payload: str) -> Dict[str, Any]:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        padded = payload + ("0" * self._degree)
        quotient, remainder, steps = modulo2_divide(padded, self._generator, track_steps=True)
        return {
            "algorithm": self.display_name,
            "generator": self._generator,
            "degree": self._degree,
            "has_x_plus_1_factor": generator_has_x_plus_1_factor(self._generator),
            "payload": payload,
            "quotient": quotient,
            "remainder": remainder,
            "encoded_frame": payload + remainder,
            "division_steps": steps,
            "formatted_text": format_crc_working(payload, generator=self._generator),
        }


# ======================================================================
# STANDARDIZED BYTE-ORIENTED PARAMETERIZED CRC ENGINE (SECTION 18)
# ======================================================================


@dataclass(frozen=True)
class StandardCRCParams:
    """Rocksoft / RevEng parameterized CRC model specification."""

    name: str
    width: int
    poly: int
    init: int
    refin: bool
    refout: bool
    xorout: int
    check: int
    residue: int
    aliases: Tuple[str, ...] = ()

    @property
    def mask(self) -> int:
        return (1 << self.width) - 1

    @property
    def byte_width(self) -> int:
        if self.width % 8 != 0:
            raise ValueError(f"Byte-oriented CRC requires width multiple of 8, got {self.width}.")
        return self.width // 8


STANDARD_CRC_CONFIGS: Dict[str, StandardCRCParams] = {
    "CRC-8/SMBUS": StandardCRCParams(
        name="CRC-8/SMBUS",
        width=8,
        poly=0x07,
        init=0x00,
        refin=False,
        refout=False,
        xorout=0x00,
        check=0xF4,
        residue=0x00,
        aliases=("CRC-8", "SMBUS"),
    ),
    "CRC-16/IBM-3740": StandardCRCParams(
        name="CRC-16/IBM-3740",
        width=16,
        poly=0x1021,
        init=0xFFFF,
        refin=False,
        refout=False,
        xorout=0x0000,
        check=0x29B1,
        residue=0x0000,
        aliases=("CRC-16/CCITT-FALSE", "CCITT-FALSE"),
    ),
    "CRC-32/ISO-HDLC": StandardCRCParams(
        name="CRC-32/ISO-HDLC",
        width=32,
        poly=0x04C11DB7,
        init=0xFFFFFFFF,
        refin=True,
        refout=True,
        xorout=0xFFFFFFFF,
        check=0xCBF43926,
        residue=0xDEBB20E3,
        aliases=("CRC-32", "CRC-32/ETHERNET", "IEEE-802.3"),
    ),
}


def resolve_standard_crc(name_or_params: str | StandardCRCParams) -> StandardCRCParams:
    """Resolve a mandatory standardized CRC configuration by canonical name or alias."""
    if isinstance(name_or_params, StandardCRCParams):
        return name_or_params
    key = name_or_params.strip().upper()
    if key in STANDARD_CRC_CONFIGS:
        return STANDARD_CRC_CONFIGS[key]
    for cfg in STANDARD_CRC_CONFIGS.values():
        if key in (a.upper() for a in cfg.aliases):
            return cfg
    raise ValueError(
        f"Unknown standardized CRC configuration '{name_or_params}'. "
        f"Supported: {', '.join(STANDARD_CRC_CONFIGS.keys())}."
    )


def reflect_bits(value: int, width: int) -> int:
    """Reverse the least-significant `width` bits of integer `value`."""
    out = 0
    for _ in range(width):
        out = (out << 1) | (value & 1)
        value >>= 1
    return out


def crc_bitwise(data: bytes, params: StandardCRCParams) -> int:
    """Bitwise shift-register implementation of a parameterized standardized CRC.

    Conventions:
    - `params.poly` is the normal (non-reflected) polynomial without the implicit x^width term.
    - When `refin=True`, the register operates LSB-first using `reflect_bits(poly, width)`.
    - When `refin=False`, the register operates MSB-first using `poly`.
    - Final XOR `params.xorout` is applied after optional output reflection.
    """
    raw = validate_bytes(data, allow_empty=True, max_bytes=None, field_name="data")
    width = params.width
    mask = params.mask

    if params.refin:
        reg = reflect_bits(params.init & mask, width)
        poly_ref = reflect_bits(params.poly & mask, width)
        for byte in raw:
            reg ^= byte
            for _ in range(8):
                if reg & 1:
                    reg = (reg >> 1) ^ poly_ref
                else:
                    reg >>= 1
        if not params.refout:
            reg = reflect_bits(reg, width)
    else:
        reg = params.init & mask
        top_bit = 1 << (width - 1)
        shift = width - 8
        for byte in raw:
            reg ^= (byte << shift) if shift >= 0 else byte
            for _ in range(8):
                if reg & top_bit:
                    reg = ((reg << 1) ^ params.poly) & mask
                else:
                    reg = (reg << 1) & mask
        if params.refout:
            reg = reflect_bits(reg, width)

    return (reg ^ params.xorout) & mask


_CRC_TABLES: Dict[Tuple[int, int, bool], Tuple[int, ...]] = {}


def build_crc_table(params: StandardCRCParams) -> Tuple[int, ...]:
    """Build (and cache) the 256-entry byte lookup table for `params`."""
    cache_key = (params.width, params.poly & params.mask, params.refin)
    if cache_key in _CRC_TABLES:
        return _CRC_TABLES[cache_key]

    width = params.width
    mask = params.mask
    table: List[int] = []

    if params.refin:
        poly_ref = reflect_bits(params.poly & mask, width)
        for byte in range(256):
            reg = byte
            for _ in range(8):
                if reg & 1:
                    reg = (reg >> 1) ^ poly_ref
                else:
                    reg >>= 1
            table.append(reg & mask)
    else:
        top_bit = 1 << (width - 1)
        shift = width - 8
        for byte in range(256):
            reg = (byte << shift) if shift >= 0 else byte
            for _ in range(8):
                if reg & top_bit:
                    reg = ((reg << 1) ^ params.poly) & mask
                else:
                    reg = (reg << 1) & mask
            table.append(reg & mask)

    result = tuple(table)
    _CRC_TABLES[cache_key] = result
    return result


def crc_table_driven(data: bytes, params: StandardCRCParams) -> int:
    """256-entry lookup-table implementation computing the exact same CRC as `crc_bitwise`."""
    raw = validate_bytes(data, allow_empty=True, max_bytes=None, field_name="data")
    table = build_crc_table(params)
    width = params.width
    mask = params.mask

    if params.refin:
        reg = reflect_bits(params.init & mask, width)
        for byte in raw:
            idx = (reg ^ byte) & 0xFF
            reg = ((reg >> 8) ^ table[idx]) & mask
        if not params.refout:
            reg = reflect_bits(reg, width)
    else:
        reg = params.init & mask
        shift = width - 8
        for byte in raw:
            idx = ((reg >> shift) ^ byte) & 0xFF
            reg = (((reg << 8) & mask) ^ table[idx]) & mask
        if params.refout:
            reg = reflect_bits(reg, width)

    return (reg ^ params.xorout) & mask


def serialize_crc_bytes(crc_val: int, params: StandardCRCParams) -> bytes:
    """Serialize CRC value to bytes matching transmission convention.

    - Reflected CRCs (`refout=True`, e.g., CRC-32/ISO-HDLC): little-endian byte order
      so feeding `payload + crc_bytes` through the CRC register yields the constant residue.
    - Non-reflected CRCs (`refout=False`, e.g., CRC-8/SMBUS, CRC-16/IBM-3740): big-endian.
    """
    byteorder = "little" if params.refout else "big"
    return (crc_val & params.mask).to_bytes(params.byte_width, byteorder=byteorder)


def compute_raw_register_residue(codeword_bytes: bytes, params: StandardCRCParams) -> int:
    """Compute raw register value (before final XorOut) after processing full codeword bytes.

    For a clean codeword (`payload + serialize_crc_bytes(crc(payload))`), this equals
    `params.residue` (0x00 for SMBUS, 0x0000 for IBM-3740, 0xDEBB20E3 for ISO-HDLC).
    """
    # Compute CRC with xorout=0 to inspect pre-XorOut register residue
    res_params = StandardCRCParams(
        name=params.name,
        width=params.width,
        poly=params.poly,
        init=params.init,
        refin=params.refin,
        refout=params.refout,
        xorout=0,
        check=params.check,
        residue=params.residue,
    )
    val = crc_table_driven(codeword_bytes, res_params)
    # Note: for reflected CRC-32/ISO-HDLC, RevEng residue 0xDEBB20E3 is the register
    # value before XorOut (equivalently `(~0x2144DF1C) & 0xFFFFFFFF`). Wait:
    # Let's verify exact residue value mathematically in unit tests!
    return val


def verify_standard_crc_bytes(
    codeword_bytes: bytes,
    params: StandardCRCParams,
    implementation: str = "table",
) -> Tuple[bool, Dict[str, Any]]:
    """Verify a byte-oriented standardized CRC codeword (`payload + serialized_crc`)."""
    raw = validate_bytes(codeword_bytes, allow_empty=False, max_bytes=None, field_name="codeword_bytes")
    crc_nbytes = params.byte_width
    if len(raw) < crc_nbytes + 1:
        return False, {
            "is_valid": False,
            "error": f"Codeword length ({len(raw)} bytes) too short for {params.name} ({crc_nbytes} CRC bytes).",
        }

    payload_bytes = raw[:-crc_nbytes]
    received_crc_bytes = raw[-crc_nbytes:]
    byteorder = "little" if params.refout else "big"
    received_crc = int.from_bytes(received_crc_bytes, byteorder=byteorder)

    fn = crc_table_driven if implementation == "table" else crc_bitwise
    expected_crc = fn(payload_bytes, params)
    is_valid = received_crc == expected_crc
    hex_w = params.width // 4

    # Also compute register value over entire codeword (for educational residue contrast)
    codeword_post_xor = fn(raw, params)
    codeword_pre_xor = (codeword_post_xor ^ params.xorout) & params.mask

    return is_valid, {
        "name": params.name,
        "implementation": implementation,
        "received_crc": received_crc,
        "received_crc_hex": f"0x{received_crc:0{hex_w}X}",
        "expected_crc": expected_crc,
        "expected_crc_hex": f"0x{expected_crc:0{hex_w}X}",
        "codeword_pre_xor_residue_hex": f"0x{codeword_pre_xor:0{hex_w}X}",
        "codeword_post_xor_hex": f"0x{codeword_post_xor:0{hex_w}X}",
        "payload_bytes": payload_bytes,
        "is_valid": is_valid,
    }


class StandardCRCAlgorithm(ErrorControlAlgorithm):
    """CRS typed standardized byte-oriented CRC algorithm (`table` or `bitwise`)."""

    def __init__(self, preset: str = "CRC-32/ISO-HDLC", implementation: str = "table"):
        self._params = resolve_standard_crc(preset)
        impl = implementation.strip().lower()
        if impl not in ("table", "bitwise"):
            raise ValueError(f"Unsupported implementation '{implementation}'; use 'table' or 'bitwise'.")
        self._impl = impl
        self._config = AlgorithmConfig.from_dict(
            "crc_std",
            {"preset": self._params.name, "implementation": self._impl},
        )

    @property
    def algorithm_id(self) -> str:
        return "crc_std"

    @property
    def display_name(self) -> str:
        return f"{self._params.name} ({self._impl})"

    @property
    def params(self) -> StandardCRCParams:
        return self._params

    @property
    def config(self) -> AlgorithmConfig:
        return self._config

    def compute_bytes(self, data: bytes) -> int:
        fn = crc_table_driven if self._impl == "table" else crc_bitwise
        return fn(data, self._params)

    def encode(self, payload: str) -> EncodedFrame:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        raw_bytes, pad_bits = bits_to_bytes(payload, pad_right=True)
        crc_val = self.compute_bytes(raw_bytes)
        crc_bytes = serialize_crc_bytes(crc_val, self._params)
        padded_payload_bits = bytes_to_bits(raw_bytes)
        crc_bits = bytes_to_bits(crc_bytes)
        encoded = padded_payload_bits + crc_bits

        return EncodedFrame(
            encoded_bits=encoded,
            algorithm_id=self.algorithm_id,
            original_payload_length=len(payload),
            padding_length=pad_bits,
            redundancy_length=self._params.width,
            negotiated_config=(
                ("implementation", self._impl),
                ("original_payload_length", len(payload)),
                ("preset", self._params.name),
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

        if len(frame.received_bits) % 8 != 0:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=(
                    f"Standardized byte-oriented CRC frame length ({len(frame.received_bits)} bits) "
                    "must be a multiple of 8."
                ),
            )

        cfg = frame.config_dict()
        params = resolve_standard_crc(cfg.get("preset", self._params.name))
        impl = str(cfg.get("implementation", self._impl))
        orig_len = cfg.get("original_payload_length")

        raw_codeword, _ = bits_to_bytes(frame.received_bits, pad_right=False)
        is_valid, details = verify_standard_crc_bytes(raw_codeword, params, implementation=impl)
        if "error" in details:
            return ReceiverResult(
                status=ReceiverStatus.INVALID_FRAME,
                error_indicated=True,
                decoded_payload=None,
                failure_reason=details["error"],
            )

        payload_bits = bytes_to_bits(details["payload_bytes"])
        if orig_len is not None:
            if orig_len < 0 or orig_len > len(payload_bits):
                return ReceiverResult(
                    status=ReceiverStatus.INVALID_FRAME,
                    error_indicated=True,
                    decoded_payload=None,
                    failure_reason="Negotiated original_payload_length exceeds decoded byte length.",
                )
            decoded_payload = payload_bits[:orig_len]
        else:
            decoded_payload = payload_bits

        obs = (
            ("preset", params.name),
            ("implementation", impl),
            ("received_crc_hex", details["received_crc_hex"]),
            ("expected_crc_hex", details["expected_crc_hex"]),
            ("codeword_pre_xor_residue_hex", details["codeword_pre_xor_residue_hex"]),
        )

        if is_valid:
            return ReceiverResult(
                status=ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
                error_indicated=False,
                decoded_payload=decoded_payload,
                syndrome_or_check=details["received_crc_hex"],
                observations=obs,
            )
        return ReceiverResult(
            status=ReceiverStatus.REJECTED_ERROR_DETECTED,
            error_indicated=True,
            decoded_payload=None,
            syndrome_or_check=details["expected_crc_hex"],
            observations=obs,
            failure_reason=(
                f"{params.name} mismatch: received {details['received_crc_hex']} "
                f"!= computed {details['expected_crc_hex']}."
            ),
        )

    def trace(self, payload: str) -> Dict[str, Any]:
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        raw_bytes, pad_bits = bits_to_bytes(payload, pad_right=True)
        crc_val = self.compute_bytes(raw_bytes)
        crc_bytes = serialize_crc_bytes(crc_val, self._params)
        hex_w = self._params.width // 4
        enc = self.encode(payload)

        lines = [
            "=" * 64,
            f" STANDARDIZED CRC: {self._params.name} ({self._impl.upper()} ENGINE)",
            "=" * 64,
            f" Width={self._params.width}, Poly=0x{self._params.poly:0{hex_w}X}, "
            f"Init=0x{self._params.init:0{hex_w}X}, XorOut=0x{self._params.xorout:0{hex_w}X}",
            f" RefIn={self._params.refin}, RefOut={self._params.refout}, "
            f"Check(123456789)=0x{self._params.check:0{hex_w}X}",
            f" Input Bits ({len(payload)} bits) + Byte Pad ({pad_bits} bits) -> {len(raw_bytes)} byte(s): {raw_bytes.hex(' ').upper()}",
            f" Computed CRC       : 0x{crc_val:0{hex_w}X}",
            f" Serialized FCS     : {crc_bytes.hex(' ').upper()} ({'little-endian' if self._params.refout else 'big-endian'})",
            f" Encoded Frame Bits : {enc.encoded_bits}",
            "=" * 64,
        ]
        return {
            "algorithm": self.display_name,
            "preset": self._params.name,
            "implementation": self._impl,
            "pad_bits": pad_bits,
            "input_bytes_hex": raw_bytes.hex(" ").upper(),
            "crc_value": crc_val,
            "crc_hex": f"0x{crc_val:0{hex_w}X}",
            "crc_bytes_hex": crc_bytes.hex(" ").upper(),
            "encoded_frame": enc.encoded_bits,
            "formatted_text": "\n".join(lines),
        }
