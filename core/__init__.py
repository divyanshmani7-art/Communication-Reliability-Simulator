"""Communication Reliability Simulator (CRS) Core Architecture Package.

Exports typed data contracts (`core.models`), validation contracts
(`core.validation`), and lazily resolves higher-level components (`core.detection`,
`core.channel`, `core.evaluation`, `core.networking`, `core.analysis`, `core.history`)
to preserve clean dependency layering without circular imports.
"""

from __future__ import annotations

from typing import Any

from core.models import (
    AlgorithmConfig,
    ChannelResult,
    ChecksumStatus,
    ComparisonRegime,
    EncodedFrame,
    EvaluationResult,
    ReceiverResult,
    ReceiverStatus,
    TransmittedFrame,
    TrialRecord,
)

_LAZY_EXPORTS = {
    "ErrorDetection": ("core.detection", "ErrorDetection"),
    "ParityCheck": ("core.detection", "ParityCheck"),
    "LRC": ("core.detection", "LRC"),
    "TwoDimParity": ("core.detection", "TwoDimParity"),
    "Checksum": ("core.detection", "Checksum"),
    "CRC": ("core.detection", "CRC"),
    "StandardCRC": ("core.detection", "StandardCRC"),
    "HammingCode": ("core.detection", "HammingCode"),
    "SECDEDCode": ("core.detection", "SECDEDCode"),
    "get_detection_strategy": ("core.detection", "get_detection_strategy"),
    "TransmissionChannel": ("core.channel", "TransmissionChannel"),
    "ChannelTransmissionResult": ("core.channel", "ChannelTransmissionResult"),
    "GroundTruthEvaluator": ("core.evaluation", "GroundTruthEvaluator"),
    "Sender": ("core.networking", "Sender"),
    "Receiver": ("core.networking", "Receiver"),
    "IsolatedReceiver": ("core.networking", "IsolatedReceiver"),
    "CommunicationPipeline": ("core.networking", "CommunicationPipeline"),
    "FairComparisonEngine": ("core.networking", "FairComparisonEngine"),
    "NetworkSimulator": ("core.networking", "NetworkSimulator"),
    "ExperimentConfig": ("core.analysis", "ExperimentConfig"),
    "ExperimentResult": ("core.analysis", "ExperimentResult"),
    "ExperimentAnalyzer": ("core.analysis", "ExperimentAnalyzer"),
    "HistoryManager": ("core.history", "HistoryManager"),
    "history_manager": ("core.history", "history_manager"),
}


def __getattr__(name: str) -> Any:
    if name in _LAZY_EXPORTS:
        module_name, attr_name = _LAZY_EXPORTS[name]
        module = __import__(module_name, fromlist=[attr_name])
        return getattr(module, attr_name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AlgorithmConfig",
    "ChannelResult",
    "ChecksumStatus",
    "ComparisonRegime",
    "EncodedFrame",
    "EvaluationResult",
    "ReceiverResult",
    "ReceiverStatus",
    "TransmittedFrame",
    "TrialRecord",
    *_LAZY_EXPORTS.keys(),
]
