"""CRS Reliable Communication Protocols Package."""

from protocols.framing import (
    FRAME_FORMAT_VERSION,
    HEADER_BITS,
    MAX_FRAME_PAYLOAD_BITS,
    FrameType,
    EducationalFrame,
    encode_protocol_frame,
    decode_protocol_frame,
)
from protocols.stop_and_wait import (
    StopAndWaitConfig,
    StopAndWaitSimulator,
    ScriptedChannel,
)
from protocols.protocol_metrics import (
    compare_reliability_strategies,
)

__all__ = [
    "FRAME_FORMAT_VERSION",
    "HEADER_BITS",
    "MAX_FRAME_PAYLOAD_BITS",
    "FrameType",
    "EducationalFrame",
    "encode_protocol_frame",
    "decode_protocol_frame",
    "StopAndWaitConfig",
    "StopAndWaitSimulator",
    "ScriptedChannel",
    "compare_reliability_strategies",
]
