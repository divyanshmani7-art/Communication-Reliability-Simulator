"""Independent Ground-Truth Evaluation Layer for CRS.

Architecture Rule (CRS Specification Sections 9.4 & 25):
ONLY this layer compares original payloads, original encoded frames, channel
corruption ground truth, and isolated receiver observations to classify:
- Actual frame corruption vs actual payload corruption.
- Error detection vs undetected frame/payload corruption.
- Successful correction vs miscorrection.
- False alarms on clean frames.
- Frame erasure and detected uncorrectable frames.

Important semantic distinctions enforced here:
- A clean frame is NOT the same as a frame that merely passes verification.
- A correction attempt is NOT proof of successful correction.
- A corrupted redundancy bit does NOT necessarily corrupt application payload bits.
- A rejected corrupted frame is NOT a successfully delivered payload.
"""

from __future__ import annotations

from typing import Optional

from core.models import (
    ChannelResult,
    EncodedFrame,
    EvaluationResult,
    ReceiverResult,
    ReceiverStatus,
)


class GroundTruthEvaluator:
    """Evaluates receiver behavior against simulation ground truth."""

    @staticmethod
    def evaluate(
        *,
        original_payload: str,
        encoded_frame: EncodedFrame,
        channel_result: ChannelResult,
        receiver_result: Optional[ReceiverResult],
    ) -> EvaluationResult:
        """Produce a complete, unambiguous `EvaluationResult`."""
        payload_pos_set = set(encoded_frame.payload_bit_positions)
        if not payload_pos_set:
            payload_pos_set = set(range(encoded_frame.original_payload_length))

        corrupted_positions = channel_result.effective_corruption_positions
        frame_erased = channel_result.erased

        if frame_erased:
            return EvaluationResult(
                actual_frame_corrupted=False,
                actual_payload_corrupted=False,
                frame_erased=True,
                effective_error_count=0,
                payload_error_count=0,
                redundancy_error_count=0,
                error_indicated=False,
                correction_attempted=False,
                frame_accepted=False,
                payload_recovered_correctly=False,
                undetected_frame_corruption=False,
                undetected_payload_corruption=False,
                successful_correction=False,
                miscorrection=False,
                false_alarm=False,
                detected_uncorrectable=False,
                code_rate=encoded_frame.code_rate,
                overhead_ratio=encoded_frame.overhead_ratio,
                redundancy_bits=encoded_frame.redundancy_length,
                padding_bits=encoded_frame.padding_length,
                outcome_label="FRAME_ERASED",
            )

        if receiver_result is None:
            raise ValueError("receiver_result is required when frame was not erased.")

        payload_errors = sum(1 for p in corrupted_positions if p in payload_pos_set)
        effective_count = len(corrupted_positions)
        redundancy_errors = effective_count - payload_errors

        actual_frame_corrupted = effective_count > 0
        actual_payload_corrupted = payload_errors > 0

        error_indicated = receiver_result.error_indicated
        correction_attempted = receiver_result.correction_attempted
        frame_accepted = receiver_result.accepted
        decoded_matches = (
            frame_accepted and receiver_result.decoded_payload == original_payload
        )
        detected_uncorrectable = (
            receiver_result.status == ReceiverStatus.REJECTED_UNCORRECTABLE
        )

        # Ground-truth classifications
        false_alarm = (not actual_frame_corrupted) and error_indicated
        successful_correction = (
            actual_frame_corrupted and correction_attempted and decoded_matches
        )
        miscorrection = correction_attempted and (not decoded_matches)
        undetected_frame_corruption = (
            actual_frame_corrupted and (not error_indicated) and frame_accepted
        )
        undetected_payload_corruption = (
            undetected_frame_corruption and not decoded_matches
        )

        # Unambiguous categorical label
        if not actual_frame_corrupted:
            outcome_label = "FALSE_ALARM" if false_alarm else "CLEAN_ACCEPTED"
        elif detected_uncorrectable:
            outcome_label = "DETECTED_UNCORRECTABLE"
        elif correction_attempted:
            outcome_label = "CORRECTED_SUCCESSFULLY" if successful_correction else "MISCORRECTED"
        elif error_indicated and not frame_accepted:
            outcome_label = "ERROR_DETECTED_REJECTED"
        elif undetected_payload_corruption:
            outcome_label = "UNDETECTED_PAYLOAD_CORRUPTION"
        elif undetected_frame_corruption:
            outcome_label = "UNDETECTED_FRAME_CORRUPTION"
        else:
            outcome_label = "UNCLASSIFIED"

        return EvaluationResult(
            actual_frame_corrupted=actual_frame_corrupted,
            actual_payload_corrupted=actual_payload_corrupted,
            frame_erased=False,
            effective_error_count=effective_count,
            payload_error_count=payload_errors,
            redundancy_error_count=redundancy_errors,
            error_indicated=error_indicated,
            correction_attempted=correction_attempted,
            frame_accepted=frame_accepted,
            payload_recovered_correctly=decoded_matches,
            undetected_frame_corruption=undetected_frame_corruption,
            undetected_payload_corruption=undetected_payload_corruption,
            successful_correction=successful_correction,
            miscorrection=miscorrection,
            false_alarm=false_alarm,
            detected_uncorrectable=detected_uncorrectable,
            code_rate=encoded_frame.code_rate,
            overhead_ratio=encoded_frame.overhead_ratio,
            redundancy_bits=encoded_frame.redundancy_length,
            padding_bits=encoded_frame.padding_length,
            outcome_label=outcome_label,
        )
