"""Protocol Metrics and Reliability Strategy Comparison (Strategies A, B, C, D).

Implements CRS Specification Section 29:
- Strategy A: Error detection (CRC) without retransmission (open-loop).
- Strategy B: CRC with Stop-and-Wait ARQ.
- Strategy C: SECDED Forward Error Correction (FEC) without retransmission.
- Strategy D: Hybrid SECDED + Stop-and-Wait ARQ (correct 1-bit errors, retransmit
  on detected uncorrectable errors or frame erasure).

Evaluates all 4 strategies under equivalent payloads, forward/feedback channel
parameters, link rate, propagation delay, and retry limits without claiming any
single strategy universally dominates.
"""

from __future__ import annotations

import random
from typing import Any, Dict, List, Optional, Sequence

from algorithms import create_algorithm
from core.channel import create_channel
from core.models import ChannelResult
from core.validation import validate_binary_string
from protocols.framing import (
    HEADER_BITS,
    EducationalFrame,
    FrameType,
    decode_protocol_frame,
    encode_protocol_frame,
)
from protocols.stop_and_wait import StopAndWaitConfig, StopAndWaitSimulator


def _run_open_loop_strategy(
    payloads: Sequence[str],
    *,
    strategy_name: str,
    algorithm: Any,
    forward_channel: Any,
    config: StopAndWaitConfig,
    seed: int,
) -> Dict[str, Any]:
    """Simulate open-loop transmission (no ACKs, no retransmissions) with deterministic DES timing."""
    rng = random.Random(seed)
    sim_time_s = 0.0
    total_tx_bits = 0
    correct_deliveries = 0
    incorrect_deliveries = 0
    rejected_frames = 0
    erased_frames = 0
    fec_corrected = 0
    fec_miscorrected = 0
    correct_payload_bits = 0

    for idx, payload in enumerate(payloads):
        frame_obj = EducationalFrame(
            version=1,
            frame_type=FrameType.DATA,
            seq_num=idx % 2,
            payload_length=len(payload),
            payload=payload,
        )
        encoded = encode_protocol_frame(frame_obj, algorithm)
        tx_time = encoded.encoded_length / config.link_rate_bps
        total_tx_bits += encoded.encoded_length
        sim_time_s += tx_time

        ch_res: ChannelResult = forward_channel.transmit(encoded.encoded_bits, rng=rng)
        if ch_res.erased or ch_res.received_bits is None:
            erased_frames += 1
            continue

        parsed, rx_res, _ = decode_protocol_frame(
            ch_res.received_bits, algorithm, negotiated_config=encoded.negotiated_config
        )
        if parsed is None:
            rejected_frames += 1
            continue

        if parsed.payload == payload:
            correct_deliveries += 1
            correct_payload_bits += len(payload)
            if rx_res.correction_attempted and ch_res.effective_error_count > 0:
                fec_corrected += 1
        else:
            incorrect_deliveries += 1
            if rx_res.correction_attempted:
                fec_miscorrected += 1

    # Add final propagation + processing delay for last frame arrival
    sim_time_s += config.propagation_delay_s + config.processing_delay_s
    goodput_bps = correct_payload_bits / sim_time_s if sim_time_s > 0 else 0.0
    offered_bits = sum(len(p) for p in payloads)
    overhead_ratio = (total_tx_bits - offered_bits) / offered_bits if offered_bits > 0 else 0.0

    return {
        "strategy": strategy_name,
        "algorithm": algorithm.display_name,
        "uses_arq": False,
        "unique_payloads_offered": len(payloads),
        "correctly_delivered_payloads": correct_deliveries,
        "incorrectly_delivered_payloads": incorrect_deliveries,
        "delivery_failures": len(payloads) - correct_deliveries - incorrect_deliveries,
        "rejected_frames": rejected_frames,
        "erased_frames": erased_frames,
        "retransmissions": 0,
        "retry_exhaustion_count": 0,
        "fec_corrections_succeeded": fec_corrected,
        "fec_miscorrections": fec_miscorrected,
        "total_data_bits_transmitted": total_tx_bits,
        "total_feedback_bits_transmitted": 0,
        "total_bits_transmitted_all": total_tx_bits,
        "simulated_completion_time_s": round(sim_time_s, 6),
        "goodput_bps": round(goodput_bps, 2),
        "redundancy_overhead_ratio": round(overhead_ratio, 4),
        "delivery_success_rate": round(correct_deliveries / len(payloads), 4),
    }


def compare_reliability_strategies(
    payloads: Sequence[str],
    *,
    forward_channel_type: str = "bsc",
    forward_channel_params: Optional[Dict[str, Any]] = None,
    feedback_channel_type: str = "clean",
    feedback_channel_params: Optional[Dict[str, Any]] = None,
    crc_preset: str = "CRC-16/IBM-3740",
    config: Optional[StopAndWaitConfig] = None,
    seed: int = 42,
) -> Dict[str, Any]:
    """Compare Strategies A, B, C, and D under identical experimental conditions."""
    for idx, p in enumerate(payloads):
        validate_binary_string(p, allow_empty=False, field_name=f"payloads[{idx}]")

    cfg = config or StopAndWaitConfig()
    fwd_params = dict(forward_channel_params or {"p": 0.005})
    fb_params = dict(feedback_channel_params or {})

    crc_alg = create_algorithm("crc_std", preset=crc_preset)
    secded_alg = create_algorithm("secded")
    ack_alg = create_algorithm("crc_std", preset="CRC-8/SMBUS")

    # Strategy A: CRC detection only (no ARQ)
    strat_a = _run_open_loop_strategy(
        payloads,
        strategy_name="Strategy A: CRC Detection Only (No ARQ)",
        algorithm=crc_alg,
        forward_channel=create_channel(forward_channel_type, **fwd_params),
        config=cfg,
        seed=seed,
    )

    # Strategy B: CRC + Stop-and-Wait ARQ
    sim_b = StopAndWaitSimulator(
        data_algorithm=crc_alg,
        ack_algorithm=ack_alg,
        forward_channel=create_channel(forward_channel_type, **fwd_params),
        feedback_channel=create_channel(feedback_channel_type, **fb_params),
        config=cfg,
        seed=seed,
    )
    res_b = sim_b.run(payloads)
    mb = res_b["metrics"]
    offered_bits = mb["total_payload_bits_offered"]
    strat_b = {
        "strategy": "Strategy B: CRC + Stop-and-Wait ARQ",
        "algorithm": crc_alg.display_name,
        "uses_arq": True,
        "unique_payloads_offered": mb["unique_payloads_offered"],
        "correctly_delivered_payloads": mb["correctly_delivered_payloads"],
        "incorrectly_delivered_payloads": mb["incorrectly_delivered_payloads"],
        "delivery_failures": mb["delivery_failures"],
        "rejected_frames": mb["corrupted_data_frames_rejected"],
        "erased_frames": mb["lost_data_frames"],
        "retransmissions": mb["retransmissions"],
        "retry_exhaustion_count": mb["retry_exhaustion_count"],
        "fec_corrections_succeeded": 0,
        "fec_miscorrections": 0,
        "total_data_bits_transmitted": mb["total_data_bits_transmitted"],
        "total_feedback_bits_transmitted": mb["total_feedback_bits_transmitted"],
        "total_bits_transmitted_all": mb["total_bits_transmitted_all"],
        "simulated_completion_time_s": round(mb["simulated_completion_time_s"], 6),
        "goodput_bps": round(mb["goodput_bps"], 2),
        "redundancy_overhead_ratio": round(
            (mb["total_bits_transmitted_all"] - offered_bits) / offered_bits, 4
        )
        if offered_bits > 0
        else 0.0,
        "delivery_success_rate": round(
            mb["correctly_delivered_payloads"] / mb["unique_payloads_offered"], 4
        ),
    }

    # Strategy C: SECDED FEC only (no ARQ)
    strat_c = _run_open_loop_strategy(
        payloads,
        strategy_name="Strategy C: SECDED FEC Only (No ARQ)",
        algorithm=secded_alg,
        forward_channel=create_channel(forward_channel_type, **fwd_params),
        config=cfg,
        seed=seed,
    )

    # Strategy D: Hybrid SECDED + Stop-and-Wait ARQ
    sim_d = StopAndWaitSimulator(
        data_algorithm=secded_alg,
        ack_algorithm=ack_alg,
        forward_channel=create_channel(forward_channel_type, **fwd_params),
        feedback_channel=create_channel(feedback_channel_type, **fb_params),
        config=cfg,
        seed=seed,
    )
    res_d = sim_d.run(payloads)
    md = res_d["metrics"]
    strat_d = {
        "strategy": "Strategy D: Hybrid SECDED + Stop-and-Wait ARQ",
        "algorithm": secded_alg.display_name,
        "uses_arq": True,
        "unique_payloads_offered": md["unique_payloads_offered"],
        "correctly_delivered_payloads": md["correctly_delivered_payloads"],
        "incorrectly_delivered_payloads": md["incorrectly_delivered_payloads"],
        "delivery_failures": md["delivery_failures"],
        "rejected_frames": md["corrupted_data_frames_rejected"],
        "erased_frames": md["lost_data_frames"],
        "retransmissions": md["retransmissions"],
        "retry_exhaustion_count": md["retry_exhaustion_count"],
        "fec_corrections_succeeded": md["fec_corrections_succeeded"],
        "fec_miscorrections": md["fec_miscorrections"],
        "total_data_bits_transmitted": md["total_data_bits_transmitted"],
        "total_feedback_bits_transmitted": md["total_feedback_bits_transmitted"],
        "total_bits_transmitted_all": md["total_bits_transmitted_all"],
        "simulated_completion_time_s": round(md["simulated_completion_time_s"], 6),
        "goodput_bps": round(md["goodput_bps"], 2),
        "redundancy_overhead_ratio": round(
            (md["total_bits_transmitted_all"] - offered_bits) / offered_bits, 4
        )
        if offered_bits > 0
        else 0.0,
        "delivery_success_rate": round(
            md["correctly_delivered_payloads"] / md["unique_payloads_offered"], 4
        ),
    }

    return {
        "seed": seed,
        "payload_count": len(payloads),
        "forward_channel": {"type": forward_channel_type, "params": fwd_params},
        "feedback_channel": {"type": feedback_channel_type, "params": fb_params},
        "link_config": {
            "link_rate_bps": cfg.link_rate_bps,
            "propagation_delay_s": cfg.propagation_delay_s,
            "timeout_s": cfg.timeout_s,
            "max_retries": cfg.max_retries,
        },
        "strategies": [strat_a, strat_b, strat_c, strat_d],
        "engineering_note": (
            "No strategy universally dominates: open-loop CRC minimizes overhead on clean links "
            "but loses corrupted frames; CRC+ARQ maximizes reliability at low BER but pays RTT "
            "latency; SECDED FEC avoids round-trip delay under sparse single-bit errors but incurs "
            "100% coding redundancy and cannot recover erasures; Hybrid SECDED+ARQ combines single-bit "
            "local correction with retransmission for double-bit or erasure events."
        ),
    }
