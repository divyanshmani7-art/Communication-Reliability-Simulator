"""Stop-and-Wait ARQ (Alternating-Bit) Protocol over Discrete-Event Simulation.

Protocol Specification & Documented Assumptions (CRS Specification Section 28):
- Alternating 1-bit sequence number (0, 1, 0, 1, ...).
- Sender keeps at most 1 unacknowledged DATA frame outstanding.
- Both DATA frames (forward channel) and ACK frames (feedback channel) are
  serialized with the CRS Educational Frame Format and protected by error-control
  codes (CRC or SECDED) so header/ACK corruption is modeled honestly.
- Receiver behavior:
    * Isolated: inspects ONLY received wire bits.
    * Rejects corrupted/uncorrectable/malformed DATA frames (sends NO ACK).
    * Accepts valid DATA frame with `seq_num == expected_seq`: delivers payload
      to application layer, flips `expected_seq ^= 1`, transmits ACK(`seq_num`).
    * Receives valid duplicate DATA frame with `seq_num != expected_seq`:
      SUPPRESSES duplicate application delivery and re-transmits ACK(`seq_num`)
      so the sender can recover from a lost/corrupted ACK.
- Sender behavior:
    * Starts a retransmission timer (`timeout_s`) upon completing frame TX.
    * On receiving a valid ACK matching `current_seq` while waiting: cancels the
      active timer immediately, marks payload acknowledged, advances `current_seq ^= 1`,
      and begins sending the next queued payload.
    * Late, corrupted, or duplicate ACKs (wrong `seq_num` or arriving when not
      awaiting that sequence) are explicitly ignored without corrupting state
      or firing spurious retransmissions.
    * On timeout: increments retry counter; if `retries <= max_retries`,
      retransmits the same DATA frame; otherwise terminates delivery for that
      payload with `retry_exhaustion`.
- Channel Assumptions:
    * FIFO link delivery without unbounded arbitrary packet reordering.
    * Alternating-bit sequence numbers alone do NOT solve arbitrary unbounded
      packet reordering or delayed duplicates from earlier epochs exceeding RTT.
- Never uses `time.sleep`; all timing is deterministic virtual DES time.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence

from algorithms import ErrorControlAlgorithm, create_algorithm
from core.channel import CleanChannel
from core.models import ChannelResult, ReceiverStatus
from core.validation import validate_binary_string, validate_positive_int
from protocols.framing import (
    HEADER_BITS,
    EducationalFrame,
    FrameType,
    decode_protocol_frame,
    encode_protocol_frame,
)
from simulation.event_engine import DiscreteEventEngine, EventType


class ScriptedChannel:
    """Deterministic per-transmission channel sequence for exact protocol scenario tests.

    Each entry in `actions` is a dict specifying one transmission outcome:
    - `{"mode": "clean"}`
    - `{"mode": "erasure"}`
    - `{"mode": "flip", "positions": [0, 5]}`
    - `{"mode": "delay_extra", "extra_delay_s": 0.08}` (optional extra propagation delay)
    After the script is exhausted, falls back to `fallback_channel` (default CleanChannel).
    """

    def __init__(
        self,
        actions: Sequence[Dict[str, Any]],
        fallback_channel: Optional[Any] = None,
    ):
        self.actions = list(actions)
        self.fallback = fallback_channel if fallback_channel is not None else CleanChannel()
        self.call_count = 0

    def next_extra_delay(self) -> float:
        if self.call_count < len(self.actions):
            return float(self.actions[self.call_count].get("extra_delay_s", 0.0))
        return 0.0

    def transmit(self, frame: str, rng: Optional[random.Random] = None) -> ChannelResult:
        idx = self.call_count
        self.call_count += 1
        if idx >= len(self.actions):
            return self.fallback.transmit(frame, rng=rng)

        spec = self.actions[idx]
        mode = spec.get("mode", "clean")
        if mode == "erasure":
            return ChannelResult(
                received_bits=None,
                erased=True,
                effective_corruption_positions=(),
                channel_name="scripted_erasure",
                error_cause="Scripted frame/ACK loss for protocol verification.",
            )
        if mode == "flip":
            positions = [p for p in spec.get("positions", [0]) if 0 <= p < len(frame)]
            chars = list(frame)
            for p in positions:
                chars[p] = "1" if chars[p] == "0" else "0"
            return ChannelResult(
                received_bits="".join(chars),
                erased=False,
                effective_corruption_positions=tuple(sorted(set(positions))),
                channel_name="scripted_flip",
                error_cause="Scripted deterministic bit flip for protocol verification.",
            )
        return CleanChannel().transmit(frame, rng=rng)


@dataclass(frozen=True)
class StopAndWaitConfig:
    """Link and timer configuration for Stop-and-Wait ARQ."""

    link_rate_bps: float = 100_000.0
    propagation_delay_s: float = 0.010
    processing_delay_s: float = 0.0005
    timeout_s: float = 0.050
    max_retries: int = 5
    max_events: int = 100_000
    max_sim_duration_s: float = 3600.0


class StopAndWaitSimulator:
    """Discrete-event simulator for alternating-bit Stop-and-Wait ARQ."""

    def __init__(
        self,
        *,
        data_algorithm: Optional[ErrorControlAlgorithm] = None,
        ack_algorithm: Optional[ErrorControlAlgorithm] = None,
        forward_channel: Optional[Any] = None,
        feedback_channel: Optional[Any] = None,
        config: Optional[StopAndWaitConfig] = None,
        seed: int = 42,
    ):
        self.data_alg = data_algorithm or create_algorithm("crc_std", preset="CRC-16/IBM-3740")
        self.ack_alg = ack_algorithm or create_algorithm("crc_std", preset="CRC-8/SMBUS")
        self.forward_channel = forward_channel if forward_channel is not None else CleanChannel()
        self.feedback_channel = feedback_channel if feedback_channel is not None else CleanChannel()
        self.config = config or StopAndWaitConfig()
        self.seed = seed

    def run(self, payloads: Sequence[str]) -> Dict[str, Any]:
        """Transmit a sequence of binary payloads reliably using Stop-and-Wait ARQ."""
        if not payloads:
            raise ValueError("At least one binary payload is required.")
        for idx, p in enumerate(payloads):
            validate_binary_string(p, allow_empty=False, field_name=f"payloads[{idx}]")

        import math
        cfg = self.config
        times = (cfg.link_rate_bps, cfg.timeout_s, cfg.propagation_delay_s, cfg.processing_delay_s)
        if (not all(math.isfinite(x) and x >= 0 for x in times)
                or not cfg.link_rate_bps or not cfg.timeout_s
                or type(cfg.max_retries) is not int or cfg.max_retries < 0):
            raise ValueError("Invalid link, timer or retry settings.")
        engine = DiscreteEventEngine(
            max_events=self.config.max_events,
            max_sim_duration_s=self.config.max_sim_duration_s,
        )
        fwd_rng = random.Random(self.seed)
        fb_rng = random.Random(self.seed + 1_000_003)

        # Sender state
        payload_list = list(payloads)
        current_idx = 0
        sender_seq = 0
        retries_for_current = 0
        active_timer_id: Optional[int] = None
        awaiting_ack = False
        active_attempt_id = 0

        # Receiver state (strictly isolated from sender ground truth!)
        expected_rx_seq = 0
        delivered_payloads: List[Dict[str, Any]] = []

        # Ground-truth evaluator counters
        stats: Dict[str, Any] = {
            "unique_payloads_offered": len(payload_list),
            "correctly_delivered_payloads": 0,
            "incorrectly_delivered_payloads": 0,
            "delivery_failures": 0,
            "retry_exhaustion_count": 0,
            "duplicate_frames_received": 0,
            "duplicate_deliveries_suppressed": 0,
            "duplicate_acks_ignored": 0,
            "late_acks_ignored": 0,
            "corrupted_acks_ignored": 0,
            "lost_acks": 0,
            "lost_data_frames": 0,
            "corrupted_data_frames_rejected": 0,
            "fec_corrections_succeeded": 0,
            "fec_miscorrections": 0,
            "retransmissions": 0,
            "timeouts": 0,
            "total_data_frames_sent": 0,
            "total_ack_frames_sent": 0,
            "total_data_bits_transmitted": 0,
            "total_feedback_bits_transmitted": 0,
            "total_payload_bits_offered": sum(len(p) for p in payload_list),
            "correct_unique_payload_bits_delivered": 0,
            "header_bits_per_data_frame": HEADER_BITS,
        }

        per_payload_outcomes: List[Dict[str, Any]] = []
        current_payload_delivered_correctly = False
        current_payload_delivered_incorrectly = False

        def send_current_frame(is_retry: bool) -> None:
            nonlocal active_timer_id, awaiting_ack, active_attempt_id
            if current_idx >= len(payload_list):
                return

            payload = payload_list[current_idx]
            frame_obj = EducationalFrame(
                version=1,
                frame_type=FrameType.DATA,
                seq_num=sender_seq,
                payload_length=len(payload),
                payload=payload,
            )
            encoded = encode_protocol_frame(frame_obj, self.data_alg)
            tx_time_s = encoded.encoded_length / self.config.link_rate_bps
            active_attempt_id += 1
            attempt_id = active_attempt_id

            stats["total_data_frames_sent"] += 1
            stats["total_data_bits_transmitted"] += encoded.encoded_length
            if is_retry:
                stats["retransmissions"] += 1

            extra_delay = (
                self.forward_channel.next_extra_delay()
                if isinstance(self.forward_channel, ScriptedChannel)
                else 0.0
            )
            ch_res: ChannelResult = self.forward_channel.transmit(
                encoded.encoded_bits, rng=fwd_rng
            )

            engine.record(
                EventType.RETRY if is_retry else EventType.FRAME_TX_START,
                {
                    "payload_index": current_idx,
                    "seq_num": sender_seq,
                    "attempt": retries_for_current + 1,
                    "encoded_bits": encoded.encoded_length,
                    "channel_erased": ch_res.erased,
                    "channel_flips": ch_res.effective_error_count,
                },
            )

            awaiting_ack = True

            def on_tx_complete(_evt: Any) -> None:
                nonlocal active_timer_id
                # Start retransmission timeout timer when transmission completes
                expected_attempt = attempt_id
                expected_pidx = current_idx
                expected_s = sender_seq

                def on_timeout(_tevt: Any) -> None:
                    nonlocal retries_for_current, active_timer_id, awaiting_ack
                    nonlocal current_idx, sender_seq, current_payload_delivered_correctly, current_payload_delivered_incorrectly
                    # Guard against stale timer
                    if (not awaiting_ack) or (expected_attempt != active_attempt_id) or (expected_pidx != current_idx):
                        return
                    active_timer_id = None
                    stats["timeouts"] += 1
                    if retries_for_current < self.config.max_retries:
                        retries_for_current += 1
                        send_current_frame(is_retry=True)
                    else:
                        awaiting_ack = False
                        stats["delivery_failures"] += 1
                        stats["retry_exhaustion_count"] += 1
                        per_payload_outcomes.append(
                            {
                                "payload_index": current_idx,
                                "seq_num": expected_s,
                                "status": "RETRY_EXHAUSTED",
                                "attempts": retries_for_current + 1,
                            }
                        )
                        # ACK loss and DATA loss leave different receiver states.
                        # Without a resynchronization handshake, stop the stream.
                        for pending in range(current_idx + 1, len(payload_list)):
                            per_payload_outcomes.append({
                                "payload_index": pending, "seq_num": None,
                                "status": "NOT_SENT_AFTER_EXHAUSTION", "attempts": 0,
                            })
                        stats["unsent_payloads"] = len(payload_list) - current_idx - 1

                active_timer_id = engine.schedule(
                    self.config.timeout_s,
                    EventType.TIMEOUT,
                    on_timeout,
                    {"payload_index": expected_pidx, "seq_num": expected_s, "attempt": retries_for_current + 1},
                )

                # Schedule arrival at receiver if not erased
                if ch_res.erased or ch_res.received_bits is None:
                    stats["lost_data_frames"] += 1
                else:
                    wire_bits = ch_res.received_bits
                    neg_cfg = encoded.negotiated_config
                    pidx_snapshot = current_idx
                    orig_payload_snapshot = payload
                    flips_snapshot = ch_res.effective_error_count

                    def on_frame_arrival(_aevt: Any) -> None:
                        nonlocal expected_rx_seq, current_payload_delivered_correctly, current_payload_delivered_incorrectly
                        parsed, rx_res, parse_err = decode_protocol_frame(
                            wire_bits, self.data_alg, negotiated_config=neg_cfg
                        )
                        if parsed is None or parsed.frame_type != FrameType.DATA:
                            stats["corrupted_data_frames_rejected"] += 1
                            return

                        # Receiver accepted DATA frame (either clean, corrected, or undetected corruption)
                        if parsed.seq_num == expected_rx_seq:
                            # New payload delivery!
                            delivered_payloads.append(
                                {
                                    "payload_index": pidx_snapshot,
                                    "seq_num": parsed.seq_num,
                                    "decoded_payload": parsed.payload,
                                    "receiver_status": rx_res.status.value,
                                    "delivered_at_s": round(engine.current_time_s, 9),
                                }
                            )
                            engine.record(
                                EventType.DELIVERY,
                                {
                                    "payload_index": pidx_snapshot,
                                    "seq_num": parsed.seq_num,
                                    "receiver_status": rx_res.status.value,
                                },
                            )
                            # Ground-truth evaluation outside receiver
                            if parsed.payload == orig_payload_snapshot:
                                stats["correctly_delivered_payloads"] += 1
                                stats["correct_unique_payload_bits_delivered"] += len(orig_payload_snapshot)
                                if pidx_snapshot == current_idx:
                                    current_payload_delivered_correctly = True
                                if rx_res.correction_attempted and flips_snapshot > 0:
                                    stats["fec_corrections_succeeded"] += 1
                            else:
                                stats["incorrectly_delivered_payloads"] += 1
                                if pidx_snapshot == current_idx:
                                    current_payload_delivered_incorrectly = True
                                if rx_res.correction_attempted:
                                    stats["fec_miscorrections"] += 1

                            expected_rx_seq ^= 1
                        else:
                            # Valid duplicate DATA frame: suppress duplicate app delivery, re-ACK!
                            stats["duplicate_frames_received"] += 1
                            stats["duplicate_deliveries_suppressed"] += 1

                        # Send ACK(parsed.seq_num) after processing delay
                        ack_seq = parsed.seq_num
                        ack_frame = EducationalFrame(
                            version=1,
                            frame_type=FrameType.ACK,
                            seq_num=ack_seq,
                            payload_length=0,
                            payload="",
                        )
                        ack_encoded = encode_protocol_frame(ack_frame, self.ack_alg)
                        ack_tx_time = ack_encoded.encoded_length / self.config.link_rate_bps

                        def on_ack_tx_start(_kevt: Any) -> None:
                            stats["total_ack_frames_sent"] += 1
                            stats["total_feedback_bits_transmitted"] += ack_encoded.encoded_length
                            fb_extra = (
                                self.feedback_channel.next_extra_delay()
                                if isinstance(self.feedback_channel, ScriptedChannel)
                                else 0.0
                            )
                            fb_res: ChannelResult = self.feedback_channel.transmit(
                                ack_encoded.encoded_bits, rng=fb_rng
                            )
                            if fb_res.erased or fb_res.received_bits is None:
                                stats["lost_acks"] += 1
                                return

                            ack_wire = fb_res.received_bits
                            ack_neg_cfg = ack_encoded.negotiated_config
                            ack_sent_for_pidx = pidx_snapshot

                            def on_ack_arrival(_aaevt: Any) -> None:
                                nonlocal awaiting_ack, active_timer_id, current_idx, sender_seq
                                nonlocal retries_for_current, current_payload_delivered_correctly, current_payload_delivered_incorrectly
                                ack_parsed, ack_rx, _ = decode_protocol_frame(
                                    ack_wire, self.ack_alg, negotiated_config=ack_neg_cfg
                                )
                                if ack_parsed is None or ack_parsed.frame_type != FrameType.ACK:
                                    stats["corrupted_acks_ignored"] += 1
                                    return

                                if not awaiting_ack or current_idx >= len(payload_list):
                                    stats["late_acks_ignored"] += 1
                                    return

                                if ack_parsed.seq_num != sender_seq:
                                    stats["duplicate_acks_ignored"] += 1
                                    return

                                # Valid expected ACK arrived! Cancel timer & advance
                                if ack_sent_for_pidx != current_idx:
                                    stats["late_acks_ignored"] += 1
                                    return

                                engine.cancel(active_timer_id)
                                active_timer_id = None
                                awaiting_ack = False
                                per_payload_outcomes.append(
                                    {
                                        "payload_index": current_idx,
                                        "seq_num": sender_seq,
                                        "status": (
                                            "DELIVERED_CORRECT"
                                            if current_payload_delivered_correctly
                                            else (
                                                "DELIVERED_CORRUPTED"
                                                if current_payload_delivered_incorrectly
                                                else "ACKNOWLEDGED"
                                            )
                                        ),
                                        "attempts": retries_for_current + 1,
                                    }
                                )
                                current_idx += 1
                                sender_seq ^= 1
                                retries_for_current = 0
                                current_payload_delivered_correctly = False
                                current_payload_delivered_incorrectly = False
                                if current_idx < len(payload_list):
                                    send_current_frame(is_retry=False)

                            engine.schedule(
                                ack_tx_time + self.config.propagation_delay_s + fb_extra,
                                EventType.ACK_ARRIVAL,
                                on_ack_arrival,
                                {"ack_seq": ack_seq, "fb_flips": fb_res.effective_error_count},
                            )

                        engine.schedule(
                            self.config.processing_delay_s,
                            EventType.ACK_TX_START,
                            on_ack_tx_start,
                            {"ack_seq": ack_seq},
                        )

                    engine.schedule(
                        self.config.propagation_delay_s + extra_delay,
                        EventType.FRAME_ARRIVAL,
                        on_frame_arrival,
                        {"payload_index": pidx_snapshot, "seq_num": sender_seq, "flips": flips_snapshot},
                    )

            engine.schedule(
                tx_time_s,
                EventType.FRAME_TX_COMPLETE,
                on_tx_complete,
                {"payload_index": current_idx, "seq_num": sender_seq},
            )

        # Kick off first payload transmission at t = 0
        send_current_frame(is_retry=False)
        stats["unsent_payloads"] = 0
        des_summary = engine.run()

        sim_time = des_summary["simulated_duration_s"]
        goodput_bps = (
            stats["correct_unique_payload_bits_delivered"] / sim_time if sim_time > 0 else 0.0
        )
        total_bits_all = stats["total_data_bits_transmitted"] + stats["total_feedback_bits_transmitted"]
        eff_ratio = (
            stats["correct_unique_payload_bits_delivered"] / total_bits_all
            if total_bits_all > 0
            else 0.0
        )

        return {
            "protocol": "Stop-and-Wait ARQ (Alternating-Bit)",
            "data_algorithm": self.data_alg.display_name,
            "ack_algorithm": self.ack_alg.display_name,
            "config": {
                "link_rate_bps": self.config.link_rate_bps,
                "propagation_delay_s": self.config.propagation_delay_s,
                "processing_delay_s": self.config.processing_delay_s,
                "timeout_s": self.config.timeout_s,
                "max_retries": self.config.max_retries,
            },
            "metrics": {
                **stats,
                "total_bits_transmitted_all": total_bits_all,
                "simulated_completion_time_s": round(sim_time, 9),
                "goodput_bps": round(goodput_bps, 3),
                "effective_bit_efficiency": round(eff_ratio, 6),
                "wall_time_s": round(des_summary["wall_time_s"], 6),
                "processed_events": des_summary["processed_events"],
            },
            "delivered_payloads": delivered_payloads,
            "per_payload_outcomes": per_payload_outcomes,
            "event_log": engine.event_log,
            "assumptions": (
                "FIFO channel ordering without unbounded arbitrary reordering; alternating-bit "
                "sequence numbers (0/1); header + payload protected by data_algorithm; ACKs protected by ack_algorithm."
            ),
        }
