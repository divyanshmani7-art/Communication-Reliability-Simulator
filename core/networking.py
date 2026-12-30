"""Communication Pipeline, Isolated Receiver, and Fair Comparison Engine.

Enforces CRS Architectural Principles (Sections 9, 24, 25):
- `IsolatedReceiver` accepts ONLY `TransmittedFrame` + `ErrorControlAlgorithm`
  and never sees the original payload, original encoded frame, or channel metadata.
- `CommunicationPipeline` wires Sender -> Channel -> IsolatedReceiver -> GroundTruthEvaluator.
- `FairComparisonEngine` supports all 4 explicitly labeled comparison regimes:
    * Regime A (`PAYLOAD_TARGETED`): maps shared logical payload bit indices
      to each algorithm's encoded payload bit positions.
    * Regime B (`COMPLETE_CODEWORD`): exposes every transmitted bit to identical
      channel parameters using order-independent deterministic RNG streams.
    * Regime C (`FIXED_WEIGHT`): injects exact weight k into each codeword using
      order-independent deterministic RNG streams.
    * Regime D (`EQUAL_RESOURCE`): evaluates algorithms under a fixed transmitted-bit
      budget.
- Retains backward-compatible `Sender`, `Receiver`, and `NetworkSimulator`.
"""

from __future__ import annotations

import hashlib
import random
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from algorithms import ErrorControlAlgorithm, create_algorithm
from core.channel import (
    ChannelTransmissionResult,
    ManualChannel,
    TransmissionChannel,
    create_channel,
)
from core.detection import ErrorDetection, get_detection_strategy
from core.evaluation import GroundTruthEvaluator
from core.models import (
    ChannelResult,
    ComparisonRegime,
    EncodedFrame,
    EvaluationResult,
    ReceiverResult,
    TransmittedFrame,
)
from core.validation import ascii_to_bits, validate_binary_string


def derive_stable_seed(master_seed: int, *components: Any) -> int:
    """Derive a process-independent deterministic 64-bit integer seed via SHA-256.

    Never uses Python's randomized `hash()`.
    """
    import json
    payload = json.dumps([master_seed, *components], sort_keys=True, allow_nan=False).encode("utf-8")
    digest = hashlib.sha256(payload).digest()
    return int.from_bytes(digest[:8], byteorder="big")


class IsolatedReceiver:
    """Strictly isolated receiver entity.

    Structurally incapable of accessing original payloads, original encoded
    frames, or channel ground-truth corruption metadata.
    """

    def __init__(self, name: str = "CRS Isolated Receiver"):
        self.name = name

    def receive(
        self,
        frame: TransmittedFrame,
        algorithm: ErrorControlAlgorithm,
    ) -> ReceiverResult:
        if not isinstance(frame, TransmittedFrame):
            raise TypeError(
                "IsolatedReceiver.receive requires a TransmittedFrame (no ground-truth objects permitted)."
            )
        return algorithm.decode(frame)


@dataclass(frozen=True)
class PipelineExecutionResult:
    """Complete record of one end-to-end CRS transmission simulation."""

    original_payload: str
    algorithm_id: str
    algorithm_name: str
    encoded_frame: EncodedFrame
    channel_result: ChannelResult
    receiver_result: Optional[ReceiverResult]
    evaluation_result: EvaluationResult
    encode_time_s: float
    decode_time_s: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "original_payload": self.original_payload,
            "algorithm_id": self.algorithm_id,
            "algorithm_name": self.algorithm_name,
            "encoded_frame": self.encoded_frame.to_dict(),
            "channel_result": self.channel_result.to_dict(),
            "receiver_result": self.receiver_result.to_dict() if self.receiver_result else None,
            "evaluation_result": self.evaluation_result.to_dict(),
            "encode_time_s": self.encode_time_s,
            "decode_time_s": self.decode_time_s,
            "total_time_us": round((self.encode_time_s + self.decode_time_s) * 1e6, 3),
        }


class CommunicationPipeline:
    """Typed Sender -> Channel -> IsolatedReceiver -> GroundTruthEvaluator pipeline."""

    def __init__(self):
        self.receiver = IsolatedReceiver()
        self.evaluator = GroundTruthEvaluator()

    def run(
        self,
        payload: str,
        algorithm: ErrorControlAlgorithm,
        channel: Any,
        *,
        rng: Optional[random.Random] = None,
    ) -> PipelineExecutionResult:
        validate_binary_string(payload, allow_empty=False, field_name="payload")

        # 1. Sender encoding
        t0 = time.perf_counter()
        encoded_frame = algorithm.encode(payload)
        encode_time_s = time.perf_counter() - t0

        # 2. Channel transmission (operates strictly on encoded bits)
        channel_result: ChannelResult = channel.transmit(encoded_frame.encoded_bits, rng=rng)

        # 3. Isolated Receiver (receives ONLY TransmittedFrame stripped of ground truth)
        receiver_result: Optional[ReceiverResult] = None
        decode_time_s = 0.0
        if not channel_result.erased and channel_result.received_bits is not None:
            rx_frame = encoded_frame.to_transmitted_frame(received_bits=channel_result.received_bits)
            t1 = time.perf_counter()
            receiver_result = self.receiver.receive(rx_frame, algorithm)
            decode_time_s = time.perf_counter() - t1

        # 4. Independent Ground-Truth Evaluator
        eval_result = self.evaluator.evaluate(
            original_payload=payload,
            encoded_frame=encoded_frame,
            channel_result=channel_result,
            receiver_result=receiver_result,
        )

        return PipelineExecutionResult(
            original_payload=payload,
            algorithm_id=algorithm.algorithm_id,
            algorithm_name=algorithm.display_name,
            encoded_frame=encoded_frame,
            channel_result=channel_result,
            receiver_result=receiver_result,
            evaluation_result=eval_result,
            encode_time_s=encode_time_s,
            decode_time_s=decode_time_s,
        )


class FairComparisonEngine:
    """Order-independent fair comparison across algorithms under Regimes A, B, C, and D."""

    def __init__(self):
        self.pipeline = CommunicationPipeline()

    def compare(
        self,
        payload: str,
        algorithms: Sequence[ErrorControlAlgorithm],
        *,
        regime: ComparisonRegime = ComparisonRegime.COMPLETE_CODEWORD,
        channel_type: str = "fixed_count",
        channel_params: Optional[Dict[str, Any]] = None,
        master_seed: int = 42,
        bit_budget: int = 1024,
    ) -> Dict[str, Any]:
        """Run an order-independent comparison across `algorithms` under the chosen regime."""
        validate_binary_string(payload, allow_empty=False, field_name="payload")
        params = dict(channel_params or {})
        results: List[Dict[str, Any]] = []

        if regime == ComparisonRegime.PAYLOAD_TARGETED:
            # Draw logical payload corruption positions ONCE from dedicated payload stream
            payload_rng = random.Random(derive_stable_seed(master_seed, "regime_a_payload"))
            probe_channel = create_channel(channel_type, **params)
            probe_res: ChannelResult = probe_channel.transmit(payload, rng=payload_rng)
            if probe_res.erased:
                raise ValueError("Erasure cannot be mapped to payload flips")
            logical_positions = probe_res.effective_corruption_positions

            for alg in algorithms:
                enc_preview = alg.encode(payload)
                pos_map = enc_preview.payload_bit_positions
                mapped_positions = tuple(pos_map[idx] for idx in logical_positions)
                mapped_channel = ManualChannel(positions=mapped_positions, allow_duplicates=False)
                run_res = self.pipeline.run(payload, alg, mapped_channel)
                results.append(
                    {
                        **run_res.to_dict(),
                        "logical_payload_positions": list(logical_positions),
                        "mapped_encoded_positions": list(mapped_positions),
                    }
                )
            regime_note = (
                "Regime A (Payload-Targeted): Equivalent logical payload bit positions "
                f"{list(logical_positions)} mapped into each algorithm's encoded payload slots. "
                "Redundancy bits are NOT targeted in this regime."
            )

        elif regime == ComparisonRegime.COMPLETE_CODEWORD:
            for alg in algorithms:
                alg_seed = derive_stable_seed(master_seed, "regime_b", alg.config.to_dict())
                alg_rng = random.Random(alg_seed)
                ch = create_channel(channel_type, **params)
                run_res = self.pipeline.run(payload, alg, ch, rng=alg_rng)
                results.append(run_res.to_dict())
            regime_note = (
                "Regime B (Complete-Codeword): Every transmitted bit (payload + padding + redundancy) "
                "is exposed to identical channel parameters using order-independent deterministic seeds."
            )

        elif regime == ComparisonRegime.FIXED_WEIGHT:
            k = int(params.get("count", params.get("weight", params.get("error_amount", 2))))
            for alg in algorithms:
                alg_seed = derive_stable_seed(master_seed, "regime_c", alg.config.to_dict(), k)
                alg_rng = random.Random(alg_seed)
                ch = create_channel("fixed_count", count=k)
                run_res = self.pipeline.run(payload, alg, ch, rng=alg_rng)
                results.append(run_res.to_dict())
            regime_note = (
                f"Regime C (Fixed-Weight): Exactly k={k} distinct bit errors injected into each "
                "encoded codeword using order-independent deterministic seeds."
            )

        elif regime == ComparisonRegime.EQUAL_RESOURCE:
            for alg in algorithms:
                enc_sample = alg.encode(payload)
                frames_in_budget = max(1, bit_budget // enc_sample.encoded_length)
                delivered_payload_bits = 0
                corrupted_frames = 0
                detected_frames = 0
                corrected_frames = 0
                miscorrected_frames = 0
                undetected_frames = 0
                ch = create_channel(channel_type, **params)
                for frame_idx in range(frames_in_budget):
                    f_seed = derive_stable_seed(
                        master_seed, "regime_d", alg.config.to_dict(), frame_idx
                    )
                    f_rng = random.Random(f_seed)
                    run_res = self.pipeline.run(payload, alg, ch, rng=f_rng)
                    ev = run_res.evaluation_result
                    if ev.payload_recovered_correctly:
                        delivered_payload_bits += len(payload)
                    if ev.actual_frame_corrupted:
                        corrupted_frames += 1
                    if ev.error_indicated:
                        detected_frames += 1
                    if ev.successful_correction:
                        corrected_frames += 1
                    if ev.miscorrection:
                        miscorrected_frames += 1
                    if ev.undetected_frame_corruption:
                        undetected_frames += 1

                total_tx_bits = frames_in_budget * enc_sample.encoded_length
                results.append(
                    {
                        "algorithm_id": alg.algorithm_id,
                        "algorithm_name": alg.display_name,
                        "bit_budget": bit_budget,
                        "frames_transmitted": frames_in_budget,
                        "total_transmitted_bits": total_tx_bits,
                        "delivered_correct_payload_bits": delivered_payload_bits,
                        "effective_goodput_ratio": round(
                            delivered_payload_bits / total_tx_bits, 6
                        )
                        if total_tx_bits > 0
                        else 0.0,
                        "code_rate": round(enc_sample.code_rate, 6),
                        "corrupted_frames": corrupted_frames,
                        "detected_frames": detected_frames,
                        "corrected_frames": corrected_frames,
                        "miscorrected_frames": miscorrected_frames,
                        "undetected_frames": undetected_frames,
                    }
                )
            regime_note = (
                f"Regime D (Equal-Resource): Evaluated under a {bit_budget}-bit transmission budget, "
                "accounting for code-rate differences in frames transmitted."
            )
        else:
            raise ValueError(f"Unsupported comparison regime: {regime}")

        return {
            "regime": regime.value,
            "regime_note": regime_note,
            "payload_length": len(payload),
            "channel_type": channel_type,
            "channel_params": params,
            "master_seed": master_seed,
            "results": results,
        }


# ======================================================================
# BACKWARD-COMPATIBLE LEGACY SENDER / RECEIVER / NETWORK SIMULATOR
# ======================================================================


class Sender:
    """Backward-compatible Sender entity."""

    def __init__(self, data: str = "1011011011001100"):
        self._payload = self._validate_data(data)

    @property
    def payload(self) -> str:
        return self._payload

    @payload.setter
    def payload(self, data: str) -> None:
        self._payload = self._validate_data(data)

    def set_text_payload(self, text: str) -> str:
        binary_str = ascii_to_bits(text)
        self._payload = binary_str
        return binary_str

    def set_random_payload(self, length: int = 16, rng: Optional[random.Random] = None) -> str:
        length = max(4, min(length, 4096))
        gen = rng if rng is not None else random
        binary_str = "".join(gen.choice("01") for _ in range(length))
        self._payload = binary_str
        return binary_str

    def encode(self, detection: ErrorDetection) -> str:
        return detection.encode(self._payload)

    @staticmethod
    def _validate_data(data: str) -> str:
        cleaned = (data or "").strip()
        validate_binary_string(cleaned, allow_empty=False, field_name="payload")
        return cleaned


class Receiver:
    """Backward-compatible Receiver entity."""

    def __init__(self, name: str = "Host Receiver"):
        self.name = name

    def receive(self, frame: str, detection: ErrorDetection) -> Tuple[bool, Dict[str, Any]]:
        return detection.verify(frame)


class NetworkSimulator:
    """Backward-compatible simulation orchestrator delegating evaluation cleanly."""

    def __init__(self):
        self.sender = Sender()
        self.channel = TransmissionChannel()
        self.receiver = Receiver()

    def simulate(
        self,
        data: str,
        technique: str = "CRC",
        error_type: str = "single",
        error_amount: Union[int, float, List[int], Dict[str, Any]] = 1,
        crc_generator: str = "100000111",
        checksum_word_size: int = 8,
        forced_indices: Optional[List[int]] = None,
        rng: Optional[random.Random] = None,
    ) -> Dict[str, Any]:
        self.sender.payload = data
        detection_strategy = get_detection_strategy(
            technique=technique,
            crc_generator=crc_generator,
            checksum_word_size=checksum_word_size,
        )

        t_enc_start = time.perf_counter()
        protected_frame = self.sender.encode(detection_strategy)
        encoding_time = time.perf_counter() - t_enc_start

        channel_result: ChannelTransmissionResult = self.channel.transmit(
            frame=protected_frame,
            error_type=error_type,
            error_amount=error_amount,
            forced_indices=forced_indices,
            rng=rng,
        )

        t_chk_start = time.perf_counter()
        is_valid, diag_details = self.receiver.receive(
            channel_result.corrupted_frame,
            detection=detection_strategy,
        )
        checking_time = time.perf_counter() - t_chk_start

        error_detected = not is_valid
        total_time = encoding_time + checking_time
        overhead_bits = detection_strategy.get_redundancy_bits(data)
        overhead_pct = detection_strategy.get_overhead_percentage(data)

        # Ground-truth evaluation performed strictly OUTSIDE the receiver!
        hamming_verdict = None
        if "Hamming" in detection_strategy.name or "SECDED" in detection_strategy.name:
            decoded = diag_details.get("decoded_payload")
            if channel_result.errors_injected == 0:
                hamming_verdict = "[CLEAN TRANSMISSION]"
                diag_details["successfully_corrected"] = False
                diag_details["miscorrected"] = False
            elif diag_details.get("uncorrectable_detected"):
                hamming_verdict = "[DETECTED UNCORRECTABLE ERROR]"
                diag_details["successfully_corrected"] = False
                diag_details["miscorrected"] = False
            elif decoded == data:
                hamming_verdict = "[ERROR DETECTED AND CORRECTED]"
                diag_details["successfully_corrected"] = True
                diag_details["miscorrected"] = False
            else:
                hamming_verdict = "[ERROR DETECTED - NOT CORRECTABLE / MISCORRECTED]"
                diag_details["successfully_corrected"] = False
                diag_details["miscorrected"] = True

        explanation = self._generate_explanation(
            tech_name=detection_strategy.name,
            error_type=channel_result.error_type,
            errors_injected=channel_result.errors_injected,
            error_detected=error_detected,
            diag_details=diag_details,
        )

        return {
            "original_data": data,
            "payload_length": len(data),
            "technique": detection_strategy.name,
            "category": detection_strategy.category,
            "protected_frame": protected_frame,
            "corrupted_frame": channel_result.corrupted_frame,
            "flipped_indices": channel_result.flipped_indices,
            "errors_injected": channel_result.errors_injected,
            "error_type": channel_result.error_type,
            "error_cause": channel_result.error_cause,
            "error_introduction": channel_result.error_mechanism,
            "is_valid": is_valid,
            "error_detected": error_detected,
            "overhead_bits": overhead_bits,
            "overhead_percentage": overhead_pct,
            "encoding_time": encoding_time,
            "checking_time": checking_time,
            "processing_time": total_time,
            "diagnostics": diag_details,
            "explanation": explanation,
            "hamming_verdict": hamming_verdict,
        }

    def compare_all(
        self,
        data: str,
        error_type: str = "multiple",
        error_amount: Union[int, float, List[int], Dict[str, Any]] = 2,
        seed: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        """Compare canonical techniques using explicit payload-position mapping (Regime A)."""
        gen = random.Random(seed) if seed is not None else random
        data_len = len(data)
        probe_res = self.channel.transmit(
            data, error_type=error_type, error_amount=error_amount, rng=gen
        )
        logical_indices = probe_res.flipped_indices

        techniques = [
            ("VRC / Parity", "even", create_algorithm("vrc")),
            ("LRC", 8, create_algorithm("lrc")),
            ("2D Parity", 8, create_algorithm("two_dim_parity")),
            ("Checksum", 16, create_algorithm("internet_checksum", word_size=16)),
            ("CRC", "100000111", create_algorithm("crc_edu", generator="100000111")),
            ("Hamming (7,4)", None, create_algorithm("hamming74")),
            ("SECDED (8,4)", None, create_algorithm("secded")),
        ]

        results = []
        for tech_name, param, alg in techniques:
            enc = alg.encode(data)
            mapped = [enc.payload_bit_positions[i] for i in logical_indices if i < len(enc.payload_bit_positions)]
            res = self.simulate(
                data=data,
                technique=tech_name,
                error_type=error_type,
                error_amount=error_amount,
                crc_generator=param if tech_name == "CRC" else "100000111",
                checksum_word_size=param if tech_name == "Checksum" else 16,
                forced_indices=mapped,
            )
            res["logical_payload_indices"] = logical_indices
            results.append(res)
        return results

    @staticmethod
    def _generate_explanation(
        tech_name: str,
        error_type: str,
        errors_injected: int,
        error_detected: bool,
        diag_details: Dict[str, Any],
    ) -> str:
        if errors_injected == 0:
            return "Clean transmission. Receiver verified frame integrity with 0 channel bit errors."
        if "Parity" in tech_name or "VRC" in tech_name:
            if "2D" in tech_name:
                if error_detected:
                    return (
                        f"2D Parity DETECTED error: row syndrome failed on {diag_details.get('failed_rows', [])}, "
                        f"column syndrome failed on {diag_details.get('failed_cols', [])}."
                    )
                return "2D Parity MISSED error: even flips occurred in every affected row and column (e.g., 4-bit rectangle)."
            if errors_injected % 2 == 1:
                return f"VRC DETECTED error: odd bit-flip count ({errors_injected}) inverted overall parity."
            return f"VRC MISSED error: even bit-flip count ({errors_injected}) preserved parity invariance (d_min = 2)."
        if "LRC" in tech_name:
            if error_detected:
                return f"LRC DETECTED error: column parity mismatch on column(s) {diag_details.get('failed_columns', [])}."
            return "LRC MISSED error: even number of bit flips canceled in the same column(s)."
        if "Checksum" in tech_name:
            if error_detected:
                return f"Checksum DETECTED error: folded 1's-complement sum ({diag_details.get('final_sum_hex', '')}) != expected all-1s."
            return "Checksum MISSED error: compensating bit flips left the 1's-complement sum unchanged."
        if "CRC" in tech_name:
            if error_detected:
                return f"CRC DETECTED error: non-zero remainder/check ({diag_details.get('syndrome_remainder', diag_details.get('expected_crc_hex', ''))})."
            return "CRC MISSED error: error polynomial E(x) is divisible by generator G(x)."
        if "SECDED" in tech_name:
            if diag_details.get("uncorrectable_detected"):
                return "SECDED (8,4) REJECTED UNCORRECTABLE error: non-zero syndrome with matching overall parity (e.g., double-bit error)."
            if diag_details.get("successfully_corrected"):
                return f"SECDED (8,4) CORRECTED error at position(s) {diag_details.get('corrected_positions', [])}."
            if diag_details.get("miscorrected"):
                return "SECDED (8,4) MISCORRECTED higher-weight error (3+ bits in a single 8-bit block)."
            return "SECDED (8,4) MISSED error: higher-weight error formed another valid codeword."
        if "Hamming" in tech_name:
            if diag_details.get("successfully_corrected"):
                return f"Hamming (7,4) CORRECTED single-bit error at position(s) {diag_details.get('corrected_positions', [])}."
            if diag_details.get("miscorrected"):
                return "Hamming (7,4) MISCORRECTED multi-bit error within a 7-bit block (d_min = 3 corrects 1 bit/block)."
            if error_detected:
                return "Hamming (7,4) indicated non-zero syndrome."
            return "Hamming (7,4) MISSED error: corruption produced another valid codeword."
        return "Verification completed."
