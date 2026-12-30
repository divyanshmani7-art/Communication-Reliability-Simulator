"""Base Interface for CRS Error-Control Algorithms.

The algorithm layer is strictly pure Python (standard library only):
- No Flask, Scapy, Pandas, Matplotlib, filesystem I/O, or global random state.
- Encoding produces an immutable `EncodedFrame`.
- Decoding/verification consumes ONLY an isolated `TransmittedFrame` and
  returns a `ReceiverResult` without any access to simulation ground truth.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, Tuple

from core.models import AlgorithmConfig, EncodedFrame, ReceiverResult, TransmittedFrame


class ErrorControlAlgorithm(ABC):
    """Abstract base class for all CRS error-detection and error-correction codes."""

    @property
    @abstractmethod
    def algorithm_id(self) -> str:
        """Stable machine-readable algorithm identifier (e.g., 'vrc', 'crc_edu', 'secded')."""

    @property
    @abstractmethod
    def display_name(self) -> str:
        """Human-readable algorithm name."""

    @property
    @abstractmethod
    def config(self) -> AlgorithmConfig:
        """Immutable configuration describing algorithm parameters."""

    @property
    def supports_correction(self) -> bool:
        """Whether this algorithm attempts forward error correction."""
        return False

    @property
    def min_distance(self) -> int | None:
        """Guaranteed minimum Hamming distance d_min, if well-defined for the code."""
        return None

    @abstractmethod
    def encode(self, payload: str) -> EncodedFrame:
        """Encode a binary payload into an `EncodedFrame`."""

    @abstractmethod
    def decode(self, frame: TransmittedFrame) -> ReceiverResult:
        """Verify and (where supported) decode an isolated `TransmittedFrame`."""

    def verify(self, frame: TransmittedFrame) -> ReceiverResult:
        """Alias for `decode` emphasizing receiver-side verification."""
        return self.decode(frame)

    @abstractmethod
    def trace(self, payload: str) -> Dict[str, Any]:
        """Return structured educational trace data and formatted step-by-step text."""

    def code_metrics(self, payload_length: int) -> Dict[str, Any]:
        """Compute exact frame dimensions, code rate, and overhead for payload length `k`."""
        sample = "0" * payload_length
        enc = self.encode(sample)
        k = enc.original_payload_length
        n = enc.encoded_length
        return {
            "payload_bits_k": k,
            "encoded_bits_n": n,
            "padding_bits": enc.padding_length,
            "redundancy_bits": enc.redundancy_length,
            "total_added_bits": n - k,
            "code_rate": k / n if n > 0 else 0.0,
            "overhead_ratio": (n - k) / k if k > 0 else 0.0,
            "overhead_percentage": ((n - k) / k * 100.0) if k > 0 else 0.0,
        }
