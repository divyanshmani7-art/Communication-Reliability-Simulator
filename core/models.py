"""Core Typed Data Contracts for Communication Reliability Simulator (CRS).

Defines explicit, immutable data models and status enumerations that enforce
strict architectural boundaries:
- TransmittedFrame exposes ONLY received bits and pre-negotiated parameters to
  the Receiver (never original payloads or corruption ground truth).
- ChannelResult carries ground-truth corruption metadata exclusively for the
  Evaluation layer.
- ReceiverResult captures only what a real receiver can observe.
- EvaluationResult classifies ground-truth outcomes (detection, correction,
  miscorrection, undetected corruption, false alarm).
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, Optional, Tuple


class ReceiverStatus(str, Enum):
    """Status reported by an isolated receiver based strictly on received bits."""

    ACCEPTED_NO_ERROR_INDICATED = "ACCEPTED_NO_ERROR_INDICATED"
    REJECTED_ERROR_DETECTED = "REJECTED_ERROR_DETECTED"
    CORRECTION_ATTEMPTED = "CORRECTION_ATTEMPTED"
    REJECTED_UNCORRECTABLE = "REJECTED_UNCORRECTABLE"
    INVALID_FRAME = "INVALID_FRAME"


class ComparisonRegime(str, Enum):
    """Fair experimental comparison regimes defined in CRS Specification Section 24."""

    PAYLOAD_TARGETED = "regime_a_payload_targeted"
    COMPLETE_CODEWORD = "regime_b_complete_codeword"
    FIXED_WEIGHT = "regime_c_fixed_weight"
    EQUAL_RESOURCE = "regime_d_equal_resource"


class ChecksumStatus(str, Enum):
    """Honest protocol-level checksum audit statuses (Specification Section 38)."""

    VALID = "VALID"
    INVALID = "INVALID"
    NOT_PRESENT = "NOT_PRESENT"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass(frozen=True)
class AlgorithmConfig:
    """Immutable configuration contract for an error-control algorithm."""

    algorithm_id: str
    parameters: Tuple[Tuple[str, Any], ...] = ()
    config_version: str = "1.0"

    @classmethod
    def from_dict(
        cls,
        algorithm_id: str,
        params: Optional[Dict[str, Any]] = None,
        config_version: str = "1.0",
    ) -> "AlgorithmConfig":
        items = tuple(sorted((params or {}).items()))
        return cls(
            algorithm_id=algorithm_id,
            parameters=items,
            config_version=config_version,
        )

    def params_dict(self) -> Dict[str, Any]:
        return dict(self.parameters)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm_id": self.algorithm_id,
            "parameters": dict(self.parameters),
            "config_version": self.config_version,
        }


@dataclass(frozen=True)
class TransmittedFrame:
    """Frame representation delivered to an isolated Receiver.

    Contains ONLY bits emerging from the channel and explicitly pre-negotiated
    configuration parameters. Never carries original payloads or channel
    ground-truth corruption metadata.
    """

    received_bits: str
    algorithm_id: str
    negotiated_config: Tuple[Tuple[str, Any], ...] = ()
    frame_format_version: str = "1.0"

    def config_dict(self) -> Dict[str, Any]:
        return dict(self.negotiated_config)


@dataclass(frozen=True)
class EncodedFrame:
    """Complete encoder output produced at the Sender.

    Clearly distinguishes transmitted bits from pre-negotiated metadata and
    evaluator-only logical payload bit mappings.
    """

    encoded_bits: str
    algorithm_id: str
    original_payload_length: int
    padding_length: int
    redundancy_length: int
    negotiated_config: Tuple[Tuple[str, Any], ...] = ()
    transmitted_metadata: Tuple[Tuple[str, Any], ...] = ()
    payload_bit_positions: Tuple[int, ...] = ()
    frame_format_version: str = "1.0"

    @property
    def encoded_length(self) -> int:
        return len(self.encoded_bits)

    @property
    def code_rate(self) -> float:
        if len(self.encoded_bits) == 0:
            return 0.0
        return self.original_payload_length / len(self.encoded_bits)

    @property
    def overhead_ratio(self) -> float:
        if self.original_payload_length == 0:
            return 0.0
        return (len(self.encoded_bits) - self.original_payload_length) / self.original_payload_length

    def to_transmitted_frame(self, received_bits: Optional[str] = None) -> TransmittedFrame:
        """Build an isolated TransmittedFrame containing zero ground truth."""
        return TransmittedFrame(
            received_bits=self.encoded_bits if received_bits is None else received_bits,
            algorithm_id=self.algorithm_id,
            negotiated_config=self.negotiated_config,
            frame_format_version=self.frame_format_version,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "encoded_bits": self.encoded_bits,
            "algorithm_id": self.algorithm_id,
            "original_payload_length": self.original_payload_length,
            "encoded_length": self.encoded_length,
            "padding_length": self.padding_length,
            "redundancy_length": self.redundancy_length,
            "code_rate": round(self.code_rate, 6),
            "overhead_ratio": round(self.overhead_ratio, 6),
            "negotiated_config": dict(self.negotiated_config),
            "transmitted_metadata": dict(self.transmitted_metadata),
            "frame_format_version": self.frame_format_version,
        }


@dataclass(frozen=True)
class ChannelResult:
    """Output of a communication channel model.

    Ground-truth fields (`effective_corruption_positions`, `channel_state_trace`,
    `error_cause`, `error_mechanism`) are accessible to the Evaluator ONLY and
    must never be forwarded to the Receiver.
    """

    received_bits: Optional[str]
    erased: bool
    effective_corruption_positions: Tuple[int, ...]
    channel_name: str
    channel_config: Tuple[Tuple[str, Any], ...] = ()
    channel_state_trace: Optional[Tuple[str, ...]] = None
    error_cause: str = ""
    error_mechanism: str = ""
    seed_used: Optional[int] = None

    @property
    def effective_error_count(self) -> int:
        return len(self.effective_corruption_positions)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "received_bits": self.received_bits,
            "erased": self.erased,
            "effective_corruption_positions": list(self.effective_corruption_positions),
            "effective_error_count": self.effective_error_count,
            "channel_name": self.channel_name,
            "channel_config": dict(self.channel_config),
            "error_cause": self.error_cause,
            "error_mechanism": self.error_mechanism,
            "seed_used": self.seed_used,
        }


@dataclass(frozen=True)
class ReceiverResult:
    """Structured observation returned by an isolated Receiver."""

    status: ReceiverStatus
    error_indicated: bool
    decoded_payload: Optional[str]
    syndrome_or_check: Optional[str] = None
    correction_attempted: bool = False
    attempted_correction_positions: Tuple[int, ...] = ()
    observations: Tuple[Tuple[str, Any], ...] = ()
    failure_reason: Optional[str] = None

    @property
    def accepted(self) -> bool:
        return self.status in (
            ReceiverStatus.ACCEPTED_NO_ERROR_INDICATED,
            ReceiverStatus.CORRECTION_ATTEMPTED,
        )

    def observations_dict(self) -> Dict[str, Any]:
        return dict(self.observations)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "accepted": self.accepted,
            "error_indicated": self.error_indicated,
            "decoded_payload": self.decoded_payload,
            "syndrome_or_check": self.syndrome_or_check,
            "correction_attempted": self.correction_attempted,
            "attempted_correction_positions": list(self.attempted_correction_positions),
            "observations": dict(self.observations),
            "failure_reason": self.failure_reason,
        }


@dataclass(frozen=True)
class EvaluationResult:
    """Independent ground-truth classification produced by the Evaluation layer."""

    actual_frame_corrupted: bool
    actual_payload_corrupted: bool
    frame_erased: bool
    effective_error_count: int
    payload_error_count: int
    redundancy_error_count: int
    error_indicated: bool
    correction_attempted: bool
    frame_accepted: bool
    payload_recovered_correctly: bool
    undetected_frame_corruption: bool
    undetected_payload_corruption: bool
    successful_correction: bool
    miscorrection: bool
    false_alarm: bool
    detected_uncorrectable: bool
    code_rate: float
    overhead_ratio: float
    redundancy_bits: int
    padding_bits: int
    outcome_label: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TrialRecord:
    """Reproducible record for a single experimental trial."""

    trial_id: int
    experiment_id: str
    algorithm_config: AlgorithmConfig
    payload_length: int
    encoded_length: int
    channel_name: str
    channel_config: Tuple[Tuple[str, Any], ...]
    comparison_regime: ComparisonRegime
    trial_seed: int
    receiver_result: ReceiverResult
    evaluation_result: EvaluationResult
    encode_time_s: float = 0.0
    decode_time_s: float = 0.0

    def to_flat_dict(self) -> Dict[str, Any]:
        ev = self.evaluation_result
        rx = self.receiver_result
        return {
            "trial_id": self.trial_id,
            "experiment_id": self.experiment_id,
            "algorithm_id": self.algorithm_config.algorithm_id,
            "payload_length": self.payload_length,
            "encoded_length": self.encoded_length,
            "channel_name": self.channel_name,
            "comparison_regime": self.comparison_regime.value,
            "trial_seed": self.trial_seed,
            "receiver_status": rx.status.value,
            "error_indicated": rx.error_indicated,
            "correction_attempted": rx.correction_attempted,
            "frame_erased": ev.frame_erased,
            "actual_frame_corrupted": ev.actual_frame_corrupted,
            "actual_payload_corrupted": ev.actual_payload_corrupted,
            "effective_error_count": ev.effective_error_count,
            "payload_error_count": ev.payload_error_count,
            "redundancy_error_count": ev.redundancy_error_count,
            "frame_accepted": ev.frame_accepted,
            "payload_recovered_correctly": ev.payload_recovered_correctly,
            "undetected_frame_corruption": ev.undetected_frame_corruption,
            "undetected_payload_corruption": ev.undetected_payload_corruption,
            "successful_correction": ev.successful_correction,
            "miscorrection": ev.miscorrection,
            "false_alarm": ev.false_alarm,
            "detected_uncorrectable": ev.detected_uncorrectable,
            "code_rate": round(ev.code_rate, 6),
            "overhead_ratio": round(ev.overhead_ratio, 6),
            "redundancy_bits": ev.redundancy_bits,
            "padding_bits": ev.padding_bits,
            "outcome_label": ev.outcome_label,
            "encode_time_s": self.encode_time_s,
            "decode_time_s": self.decode_time_s,
        }
