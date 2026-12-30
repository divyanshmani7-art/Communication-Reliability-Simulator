"""Object-Oriented Error Detection Strategy Facade (Backward-Compatible + Extended).

Retains the original `ErrorDetection` OOP hierarchy (`ParityCheck`, `LRC`,
`Checksum`, `CRC`, `HammingCode`) and extends it with `TwoDimParity`,
`StandardCRC`, and `SECDEDCode`.

Note on Receiver Isolation:
The canonical receiver-isolated CRS API lives in `algorithms.*` +
`core.networking.CommunicationPipeline` + `core.evaluation.GroundTruthEvaluator`.
Legacy `HammingCode` retains its method signature for existing regression tests
(`tests/test_additions.py`) while delegating pure decoding to `algorithms.hamming`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, Optional, Tuple

from algorithms.checksum import (
    add_checksum,
    format_checksum_working,
    verify_checksum_detailed,
)
from algorithms.crc import (
    CRC_POLYNOMIALS,
    StandardCRCAlgorithm,
    crc_check_detailed,
    crc_encode,
    format_crc_working,
)
from algorithms.hamming import (
    format_hamming_working,
    hamming_decode,
    hamming_encode,
)
from algorithms.lrc import add_lrc, check_lrc, format_lrc_working
from algorithms.parity import add_vrc, check_vrc, format_vrc_working
from algorithms.secded import (
    format_secded_working,
    secded_decode,
    secded_encode,
)
from algorithms.two_dim_parity import (
    check_2d_parity,
    encode_2d_parity,
    format_2d_matrix_display,
)
from core.models import TransmittedFrame


class ErrorDetection(ABC):
    """Abstract Base Class for legacy OOP error-detection strategies."""

    def __init__(self, name: str, category: str):
        self._name = name
        self._category = category

    @property
    def name(self) -> str:
        return self._name

    @property
    def category(self) -> str:
        return self._category

    @abstractmethod
    def encode(self, data: str) -> str:
        pass

    @abstractmethod
    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        pass

    @abstractmethod
    def get_working_steps(self, data: str) -> str:
        pass

    @abstractmethod
    def get_redundancy_bits(self, data: str) -> int:
        pass

    def get_overhead_percentage(self, data: str) -> float:
        if not data:
            return 0.0
        return (self.get_redundancy_bits(data) / len(data)) * 100.0


class ParityCheck(ErrorDetection):
    def __init__(self, mode: str = "even"):
        super().__init__(name="Parity Check (VRC)", category="Linear Parity")
        self.mode = mode.lower()

    def encode(self, data: str) -> str:
        return add_vrc(data, mode=self.mode)

    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        return check_vrc(frame, mode=self.mode)

    def get_working_steps(self, data: str) -> str:
        return format_vrc_working(data, mode=self.mode)

    def get_redundancy_bits(self, data: str) -> int:
        return 1


class LRC(ErrorDetection):
    def __init__(self, block_size: int = 8):
        super().__init__(name="LRC", category="Block Parity")
        self.block_size = block_size

    def encode(self, data: str) -> str:
        return add_lrc(data, block_size=self.block_size)

    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        return check_lrc(frame, block_size=self.block_size)

    def get_working_steps(self, data: str) -> str:
        return format_lrc_working(data, block_size=self.block_size)

    def get_redundancy_bits(self, data: str) -> int:
        padded_len = ((len(data) + self.block_size - 1) // self.block_size) * self.block_size
        return (padded_len - len(data)) + self.block_size


class TwoDimParity(ErrorDetection):
    def __init__(self, col_size: int = 8, correction_mode: bool = False):
        super().__init__(name="2D Parity", category="Product Parity")
        self.col_size = col_size
        self.correction_mode = correction_mode

    def encode(self, data: str) -> str:
        frame, _ = encode_2d_parity(data, col_size=self.col_size)
        return frame

    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        return check_2d_parity(
            frame, col_size=self.col_size, attempt_correction=self.correction_mode
        )

    def get_working_steps(self, data: str) -> str:
        _, details = encode_2d_parity(data, col_size=self.col_size)
        return format_2d_matrix_display(details)

    def get_redundancy_bits(self, data: str) -> int:
        frame, _ = encode_2d_parity(data, col_size=self.col_size)
        return len(frame) - len(data)


class Checksum(ErrorDetection):
    def __init__(self, word_size: int = 8):
        name = (
            "16-bit Internet Checksum (RFC 1071)"
            if word_size == 16
            else f"{word_size}-bit Checksum"
        )
        super().__init__(name=name, category="Arithmetic Checksum")
        self.word_size = word_size

    def encode(self, data: str) -> str:
        return add_checksum(data, word_size=self.word_size)

    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        return verify_checksum_detailed(frame, word_size=self.word_size)

    def get_working_steps(self, data: str) -> str:
        return format_checksum_working(data, word_size=self.word_size)

    def get_redundancy_bits(self, data: str) -> int:
        rem = len(data) % self.word_size
        pad_bits = (self.word_size - rem) % self.word_size
        return pad_bits + self.word_size


class CRC(ErrorDetection):
    def __init__(self, generator: str = "100000111"):
        deg = len(generator) - 1
        name = f"CRC-{deg}"
        for k, v in CRC_POLYNOMIALS.items():
            if v.get("generator") == generator:
                name = k
                break
        super().__init__(name=name, category="Polynomial Division")
        self.generator = generator

    def encode(self, data: str) -> str:
        return crc_encode(data, generator=self.generator)

    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        return crc_check_detailed(frame, generator=self.generator)

    def get_working_steps(self, data: str) -> str:
        return format_crc_working(data, generator=self.generator)

    def get_redundancy_bits(self, data: str) -> int:
        return len(self.generator) - 1


class StandardCRC(ErrorDetection):
    def __init__(self, preset: str = "CRC-32/ISO-HDLC", implementation: str = "table"):
        self._alg = StandardCRCAlgorithm(preset=preset, implementation=implementation)
        super().__init__(name=self._alg.display_name, category="Standardized CRC")
        self._last_len: Optional[int] = None

    def encode(self, data: str) -> str:
        self._last_len = len(data)
        return self._alg.encode(data).encoded_bits

    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        cfg = (
            ("implementation", self._alg.config.params_dict()["implementation"]),
            ("preset", self._alg.params.name),
        )
        if self._last_len is not None:
            cfg = (*cfg, ("original_payload_length", self._last_len))
        rx = self._alg.decode(
            TransmittedFrame(received_bits=frame, algorithm_id="crc_std", negotiated_config=cfg)
        )
        return (not rx.error_indicated), rx.observations_dict()

    def get_working_steps(self, data: str) -> str:
        return self._alg.trace(data)["formatted_text"]

    def get_redundancy_bits(self, data: str) -> int:
        enc = self._alg.encode(data)
        return enc.encoded_length - enc.original_payload_length


class HammingCode(ErrorDetection):
    """Legacy OOP adapter for Hamming (7,4).

    Preserves compatibility with `tests/test_additions.py`. For strictly
    receiver-isolated workflows, use `algorithms.hamming.Hamming74Algorithm`
    paired with `core.evaluation.GroundTruthEvaluator`.
    """

    def __init__(self):
        super().__init__(name="Hamming (7,4)", category="Error-Correcting Code")
        self._last_payload: Optional[str] = None
        self._last_payload_len: Optional[int] = None

    def encode(self, data: str) -> str:
        self._last_payload = data
        self._last_payload_len = len(data)
        return hamming_encode(data)

    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        orig_len = self._last_payload_len
        corr_frame, decoded_payload, block_info = hamming_decode(
            frame, original_payload_len=orig_len
        )
        any_error_detected = any(b["error_detected"] for b in block_info)
        is_clean = not any_error_detected

        corrected_positions = []
        syndromes = []
        for b in block_info:
            syndromes.append(b["syndrome_bin"])
            if b["error_position"] is not None:
                corrected_positions.append(b["block_index"] * 7 + (b["error_position"] - 1))

        # Ground-truth check only when legacy adapter was called directly in a roundtrip
        if self._last_payload is not None:
            matches_original = decoded_payload == self._last_payload
            successfully_corrected = any_error_detected and matches_original
            miscorrected = any_error_detected and not matches_original
        else:
            successfully_corrected = False
            miscorrected = False

        diagnostics = {
            "syndromes": syndromes,
            "error_detected": any_error_detected,
            "corrected": any_error_detected,
            "successfully_corrected": successfully_corrected,
            "miscorrected": miscorrected,
            "corrected_positions": corrected_positions,
            "corrected_frame": corr_frame,
            "decoded_payload": decoded_payload,
            "block_info": block_info,
        }
        return is_clean, diagnostics

    def get_working_steps(self, data: str) -> str:
        return format_hamming_working(data)

    def get_redundancy_bits(self, data: str) -> int:
        rem = len(data) % 4
        num_blocks = (len(data) + (4 - rem if rem != 0 else 0)) // 4
        return (num_blocks * 7) - len(data)


class SECDEDCode(ErrorDetection):
    """OOP adapter for Extended Hamming (8,4) SECDED."""

    def __init__(self):
        super().__init__(name="Extended Hamming (8,4) SECDED", category="Error-Correcting Code (SEC-DED)")
        self._last_payload_len: Optional[int] = None

    def encode(self, data: str) -> str:
        self._last_payload_len = len(data)
        return secded_encode(data)

    def verify(self, frame: str) -> Tuple[bool, Dict[str, Any]]:
        corr_frame, decoded_payload, block_info = secded_decode(
            frame, original_payload_len=self._last_payload_len
        )
        uncorrectable = any(b["uncorrectable_detected"] for b in block_info)
        any_error = any(b["error_detected"] for b in block_info)
        corrected_positions = [
            b["block_index"] * 8 + (b["corrected_position_1based"] - 1)
            for b in block_info
            if b["corrected_position_1based"] is not None
        ]
        diagnostics = {
            "syndromes": [
                f"{b['syndrome_bin']}/P{int(b['overall_parity_mismatch'])}" for b in block_info
            ],
            "error_detected": any_error,
            "uncorrectable_detected": uncorrectable,
            "correction_attempted": (not uncorrectable) and len(corrected_positions) > 0,
            "corrected_positions": corrected_positions,
            "corrected_frame": corr_frame,
            "decoded_payload": decoded_payload,
            "block_info": block_info,
        }
        return (not any_error), diagnostics

    def get_working_steps(self, data: str) -> str:
        return format_secded_working(data)

    def get_redundancy_bits(self, data: str) -> int:
        rem = len(data) % 4
        num_blocks = (len(data) + (4 - rem if rem != 0 else 0)) // 4
        return (num_blocks * 8) - len(data)


def get_detection_strategy(
    technique: str,
    crc_generator: str = "100000111",
    checksum_word_size: int = 8,
    parity_mode: str = "even",
) -> ErrorDetection:
    """Factory creating an `ErrorDetection` strategy instance."""
    tech = technique.strip().lower()
    if "2d" in tech or "two_dim" in tech or "two-dim" in tech:
        return TwoDimParity(col_size=8, correction_mode="correct" in tech)
    if "parity" in tech or "vrc" in tech:
        return ParityCheck(mode=parity_mode)
    if "lrc" in tech:
        return LRC(block_size=8)
    if "checksum" in tech or "rfc1071" in tech:
        return Checksum(word_size=checksum_word_size)
    if "secded" in tech or "8,4" in tech or "hamming84" in tech:
        return SECDEDCode()
    if "hamming" in tech:
        return HammingCode()
    if "smbus" in tech or "ibm-3740" in tech or "ccitt-false" in tech or "iso-hdlc" in tech:
        return StandardCRC(preset=technique.strip())
    if "crc" in tech:
        gen = crc_generator
        for k, v in CRC_POLYNOMIALS.items():
            if k.lower() == tech:
                gen = v["generator"]
                break
        return CRC(generator=gen)
    return CRC(generator=crc_generator)
