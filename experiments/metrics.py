"""Metrics Aggregation Module for CRS Experiments.

Implements CRS Specification Section 33:
- Explicit numerator and denominator definitions for Channel, Detection,
  Correction, Efficiency, and Computational metrics.
- Reports `None` (unavailable) whenever a denominator is zero rather than
  fabricating zero.
- Preserves raw counts alongside rates and confidence intervals.
- Retains backward-compatible CSV aggregation functions for legacy callers.
"""

from __future__ import annotations

import csv
from typing import Any, Dict, List, Optional, Sequence

from core.models import TrialRecord
from experiments.statistics import (
    descriptive_stats,
    exact_zero_failure_upper_bound,
    wilson_confidence_interval,
)


def _safe_ratio(num: float, den: float) -> Optional[float]:
    if den == 0:
        return None
    return num / den


def aggregate_trial_records(
    records: Sequence[TrialRecord],
    *,
    confidence: float = 0.95,
    assume_independent_trials: bool = True,
) -> List[Dict[str, Any]]:
    """Aggregate typed `TrialRecord` objects grouped by experimental condition.

    For correlated channels (e.g., persistent Gilbert-Elliott), set
    `assume_independent_trials=False` so Bernoulli Wilson CIs are marked
    inapplicable instead of misleadingly applied to correlated draws.
    """
    groups: Dict[tuple, List[TrialRecord]] = {}
    for rec in records:
        key = (
            rec.algorithm_config.algorithm_id,
            str(rec.algorithm_config.parameters),
            rec.channel_name,
            str(rec.channel_config),
            rec.comparison_regime.value,
            rec.payload_length,
        )
        groups.setdefault(key, []).append(rec)

    aggregated: List[Dict[str, Any]] = []
    for key, group in groups.items():
        first = group[0]
        n_trials = len(group)
        is_correlated = (not assume_independent_trials) or (
            first.channel_name == "gilbert_elliott"
            and dict(first.channel_config).get("persist_state", True)
        )

        total_tx_bits = sum(r.encoded_length for r in group)
        total_flipped_bits = sum(r.evaluation_result.effective_error_count for r in group)
        erased_frames = sum(1 for r in group if r.evaluation_result.frame_erased)
        received_frames = n_trials - erased_frames

        corrupted_frames = sum(1 for r in group if r.evaluation_result.actual_frame_corrupted)
        clean_frames = sum(
            1
            for r in group
            if (not r.evaluation_result.frame_erased) and (not r.evaluation_result.actual_frame_corrupted)
        )
        corrupted_indicated = sum(
            1
            for r in group
            if r.evaluation_result.actual_frame_corrupted and r.evaluation_result.error_indicated
        )
        undetected_frame_corruptions = sum(
            1 for r in group if r.evaluation_result.undetected_frame_corruption
        )
        undetected_payload_corruptions = sum(
            1 for r in group if r.evaluation_result.undetected_payload_corruption
        )
        false_alarms = sum(1 for r in group if r.evaluation_result.false_alarm)

        correction_attempts = sum(1 for r in group if r.evaluation_result.correction_attempted)
        successful_corrections = sum(1 for r in group if r.evaluation_result.successful_correction)
        miscorrections = sum(1 for r in group if r.evaluation_result.miscorrection)
        detected_uncorrectable = sum(1 for r in group if r.evaluation_result.detected_uncorrectable)
        correct_recoveries = sum(1 for r in group if r.evaluation_result.payload_recovered_correctly)
        accepted_frames = sum(1 for r in group if r.evaluation_result.frame_accepted)

        # Rates (None if denominator is 0!)
        observed_ber = _safe_ratio(total_flipped_bits, total_tx_bits)
        frame_corruption_rate = _safe_ratio(corrupted_frames, received_frames)
        frame_erasure_rate = _safe_ratio(erased_frames, n_trials)
        det_rate_given_corrupt = _safe_ratio(corrupted_indicated, corrupted_frames)
        undet_rate_given_corrupt = _safe_ratio(undetected_frame_corruptions, corrupted_frames)
        false_alarm_rate_given_clean = _safe_ratio(false_alarms, clean_frames)
        residual_errors = sum(
            r.evaluation_result.frame_accepted and not r.evaluation_result.payload_recovered_correctly
            for r in group
        )
        residual_payload_corrupt_rate = _safe_ratio(residual_errors, n_trials)
        recovery_rate = _safe_ratio(correct_recoveries, n_trials)
        correction_success_rate = _safe_ratio(successful_corrections, correction_attempts)
        miscorrection_rate = _safe_ratio(miscorrections, correction_attempts)

        # Confidence intervals (applied ONLY when independent Bernoulli assumption holds)
        if not is_correlated and corrupted_frames > 0:
            det_ci = wilson_confidence_interval(corrupted_indicated, corrupted_frames, confidence=confidence)
            det_ci_lo = det_ci["lower"]
            det_ci_hi = det_ci["upper"]
            zero_miss_upper = (
                exact_zero_failure_upper_bound(corrupted_frames, confidence=confidence)
                if undetected_frame_corruptions == 0
                else None
            )
            ci_method = "wilson_bernoulli_independent"
        else:
            det_ci_lo = None
            det_ci_hi = None
            zero_miss_upper = None
            ci_method = "not_applicable_correlated_or_zero_corrupted"

        enc_us_stats = descriptive_stats([r.encode_time_s * 1e6 for r in group])
        dec_us_stats = descriptive_stats([r.decode_time_s * 1e6 for r in group])
        total_time_s = sum(r.encode_time_s + r.decode_time_s for r in group)
        throughput_bps = _safe_ratio(total_tx_bits, total_time_s)

        mean_code_rate = sum(r.evaluation_result.code_rate for r in group) / n_trials
        mean_overhead = sum(r.evaluation_result.overhead_ratio for r in group) / n_trials
        mean_redundancy = sum(r.evaluation_result.redundancy_bits for r in group) / n_trials
        mean_padding = sum(r.evaluation_result.padding_bits for r in group) / n_trials

        aggregated.append(
            {
                "algorithm_id": first.algorithm_config.algorithm_id,
                "algorithm_params": dict(first.algorithm_config.parameters),
                "channel_name": first.channel_name,
                "channel_config": dict(first.channel_config),
                "comparison_regime": first.comparison_regime.value,
                "payload_length": first.payload_length,
                "encoded_length": first.encoded_length,
                "trials": n_trials,
                # Channel metrics
                "total_transmitted_bits": total_tx_bits,
                "total_flipped_bits": total_flipped_bits,
                "observed_ber": observed_ber,
                "frame_corruption_rate": frame_corruption_rate,
                "frame_erasure_rate": frame_erasure_rate,
                # Detection metrics (raw counts + conditional rates)
                "clean_frames": clean_frames,
                "corrupted_frames": corrupted_frames,
                "erased_frames": erased_frames,
                "corrupted_error_indicated": corrupted_indicated,
                "undetected_frame_corruptions": undetected_frame_corruptions,
                "undetected_payload_corruptions": undetected_payload_corruptions,
                "false_alarms": false_alarms,
                "detection_rate_given_corruption": det_rate_given_corrupt,
                "detection_ci_lower": det_ci_lo,
                "detection_ci_upper": det_ci_hi,
                "zero_miss_95_upper_bound": zero_miss_upper,
                "ci_method": ci_method,
                "undetected_frame_corruption_rate": undet_rate_given_corrupt,
                "false_alarm_rate_given_clean": false_alarm_rate_given_clean,
                # Correction metrics
                "correction_attempts": correction_attempts,
                "successful_corrections": successful_corrections,
                "miscorrections": miscorrections,
                "detected_uncorrectable": detected_uncorrectable,
                "accepted_frames": accepted_frames,
                "correct_payload_recoveries": correct_recoveries,
                "payload_recovery_rate": recovery_rate,
                "correction_success_rate_given_attempt": correction_success_rate,
                "miscorrection_rate_given_attempt": miscorrection_rate,
                "residual_payload_corruption_rate": residual_payload_corrupt_rate,
                # Efficiency metrics
                "mean_code_rate": round(mean_code_rate, 6),
                "mean_overhead_ratio": round(mean_overhead, 6),
                "mean_redundancy_bits": round(mean_redundancy, 3),
                "mean_padding_bits": round(mean_padding, 3),
                # Computational metrics
                "median_encode_us": enc_us_stats["median"],
                "median_decode_us": dec_us_stats["median"],
                "mean_encode_us": enc_us_stats["mean"],
                "mean_decode_us": dec_us_stats["mean"],
                "processing_throughput_bits_per_s": throughput_bps,
            }
        )

    return aggregated


# ======================================================================
# BACKWARD-COMPATIBLE LEGACY CSV METRICS FUNCTIONS
# ======================================================================


def load_raw_results(filename: str = "experiment_results.csv") -> List[Dict[str, Any]]:
    results = []
    with open(filename, "r", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            results.append(
                {
                    "technique": row["technique"],
                    "error_type": row["error_type"],
                    "data_size": int(row["data_size"]),
                    "error_amount": int(row["error_amount"]),
                    "trial": int(row["trial"]),
                    "errors_injected": int(row.get("errors_injected", 0)),
                    "error_detected": row["error_detected"].strip().lower() == "true",
                    "is_valid": row.get("is_valid", "true").strip().lower() == "true",
                    "processing_time": float(row["processing_time"]),
                    "overhead_bits": int(row["overhead_bits"]),
                    "overhead_percentage": float(row["overhead_percentage"]),
                }
            )
    return results


def calculate_metrics(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    groups: Dict[tuple, Dict[str, Any]] = {}
    for row in results:
        key = (row["technique"], row["error_type"], row["data_size"], row["error_amount"])
        if key not in groups:
            groups[key] = {
                "total": 0,
                "detected": 0,
                "valid": 0,
                "processing_time": 0.0,
                "overhead_bits": 0,
                "overhead_percentage": 0.0,
            }
        g = groups[key]
        g["total"] += 1
        if row["error_detected"]:
            g["detected"] += 1
        if row["is_valid"]:
            g["valid"] += 1
        g["processing_time"] += row["processing_time"]
        g["overhead_bits"] += row["overhead_bits"]
        g["overhead_percentage"] += row["overhead_percentage"]

    metrics = []
    for key, val in groups.items():
        technique, error_type, data_size, error_amount = key
        total = val["total"]
        detected = val["detected"]
        valid = val["valid"]
        undetected = total - detected
        is_clean = error_type == "clean"
        if is_clean:
            detection_rate = None
            undetected_rate = None
            clean_accuracy = (valid / total) * 100.0 if total > 0 else None
        else:
            detection_rate = (detected / total) * 100.0 if total > 0 else None
            undetected_rate = (undetected / total) * 100.0 if total > 0 else None
            clean_accuracy = None

        avg_time = val["processing_time"] / total if total > 0 else 0.0
        metrics.append(
            {
                "technique": technique,
                "error_type": error_type,
                "data_size": data_size,
                "error_amount": error_amount,
                "total_trials": total,
                "detected": detected,
                "undetected": undetected,
                "detection_rate": round(detection_rate, 2) if detection_rate is not None else "",
                "undetected_rate": round(undetected_rate, 2) if undetected_rate is not None else "",
                "clean_accuracy": round(clean_accuracy, 2) if clean_accuracy is not None else "",
                "average_processing_time": avg_time,
                "average_processing_time_us": round(avg_time * 1e6, 2),
                "average_overhead_bits": val["overhead_bits"] / total if total > 0 else 0.0,
                "average_overhead_percentage": round(
                    val["overhead_percentage"] / total if total > 0 else 0.0, 4
                ),
            }
        )
    return metrics


def save_metrics(metrics: List[Dict[str, Any]], filename: str = "metrics_results.csv") -> None:
    if not metrics:
        return
    fieldnames = list(metrics[0].keys())
    with open(filename, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(metrics)


def compute_and_save_metrics(
    input_file: str = "experiment_results.csv",
    output_file: str = "metrics_results.csv",
    verbose: bool = True,
) -> List[Dict[str, Any]]:
    raw = load_raw_results(input_file)
    metrics = calculate_metrics(raw)
    save_metrics(metrics, output_file)
    if verbose:
        print(f"Aggregated {len(metrics)} configurations from {len(raw):,} trials to {output_file}.")
    return metrics
