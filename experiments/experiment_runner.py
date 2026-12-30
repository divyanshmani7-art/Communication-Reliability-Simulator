"""Configuration-Driven Reproducible Experiment Runner for CRS.

Implements CRS Specification Sections 30-35:
- Machine-readable JSON configuration schema v1.0.
- Stable SHA-256 deterministic seed derivation per trial (independent of
  algorithm execution order and independent of Python's `hash()` randomization).
- Full reproducibility metadata export (`metadata.json`: software version,
  git commit, Python version, dependency versions, platform, metric definitions).
- Exports: `config.json`, `metadata.json`, `raw_trials.csv`,
  `aggregated_metrics.csv`, `summary.md`.
- Keeps new CRS results cleanly separated from historical prototype CSVs.
- Retains backward-compatible `run_all_experiments(...)` for legacy callers.
"""

from __future__ import annotations

import csv
import json
import os
import platform
import random
import subprocess
import sys
import time
from datetime import datetime, timezone
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Union

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from algorithms import create_algorithm
from core.channel import ManualChannel, create_channel
from core.models import ComparisonRegime, TrialRecord
from core.networking import CommunicationPipeline, derive_stable_seed
from experiments.metrics import aggregate_trial_records
from simulation.simulator import simulate

CRS_SOFTWARE_VERSION = "1.0.0-rc1"


def _get_git_commit() -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=PROJECT_ROOT,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        return out.decode("utf-8").strip()
    except Exception:
        return None


def _get_dependency_versions() -> Dict[str, Optional[str]]:
    pkgs = ["flask", "numpy", "pandas", "matplotlib", "scapy"]
    versions: Dict[str, Optional[str]] = {}
    for pkg in pkgs:
        try:
            versions[pkg] = importlib_metadata.version(pkg)
        except importlib_metadata.PackageNotFoundError:
            versions[pkg] = None
    return versions


def _generate_payload(length: int, policy: str, rng: random.Random) -> str:
    if policy == "uniform_random":
        return "".join("1" if rng.random() < 0.5 else "0" for _ in range(length))
    if policy == "all_zeros":
        return "0" * length
    if policy == "all_ones":
        return "1" * length
    if policy == "alternating":
        return "".join("1" if i % 2 == 0 else "0" for i in range(length))
    raise ValueError(f"Unsupported payload_policy '{policy}'.")


def _parse_regime(regime_str: str) -> ComparisonRegime:
    norm = regime_str.strip().lower()
    for r in ComparisonRegime:
        if norm in (r.value, r.name.lower()):
            return r
    mapping = {
        "a": ComparisonRegime.PAYLOAD_TARGETED,
        "regime_a": ComparisonRegime.PAYLOAD_TARGETED,
        "payload_targeted": ComparisonRegime.PAYLOAD_TARGETED,
        "b": ComparisonRegime.COMPLETE_CODEWORD,
        "regime_b": ComparisonRegime.COMPLETE_CODEWORD,
        "complete_codeword": ComparisonRegime.COMPLETE_CODEWORD,
        "c": ComparisonRegime.FIXED_WEIGHT,
        "regime_c": ComparisonRegime.FIXED_WEIGHT,
        "fixed_weight": ComparisonRegime.FIXED_WEIGHT,
        "d": ComparisonRegime.EQUAL_RESOURCE,
        "regime_d": ComparisonRegime.EQUAL_RESOURCE,
        "equal_resource": ComparisonRegime.EQUAL_RESOURCE,
    }
    if norm in mapping:
        return mapping[norm]
    raise ValueError(f"Unsupported comparison_regime '{regime_str}'.")


def estimate_workload(config: Dict[str, Any]) -> Dict[str, int]:
    """Estimate total trials before running an experiment configuration."""
    n_alg = len(config.get("algorithms", []))
    n_len = len(config.get("payload_lengths", []))
    n_ch = len(config.get("channels", []))
    trials = int(config.get("trials", 50))
    return {
        "algorithms": n_alg,
        "payload_lengths": n_len,
        "channels": n_ch,
        "trials_per_cell": trials,
        "total_cells": n_alg * n_len * n_ch,
        "total_trials": n_alg * n_len * n_ch * trials,
    }


def run_experiment_from_config(
    config_or_path: Union[str, Path, Dict[str, Any]],
    *,
    output_dir: Optional[Union[str, Path]] = None,
    write_outputs: bool = True,
    verbose: bool = False,
) -> Dict[str, Any]:
    """Execute a complete reproducible CRS experiment from a JSON config dict or path."""
    if isinstance(config_or_path, (str, Path)):
        with open(config_or_path, "r", encoding="utf-8") as f:
            config = json.load(f)
    else:
        config = dict(config_or_path)

    import re
    experiment_id = config.get("experiment_id")
    if not isinstance(experiment_id, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", experiment_id):
        raise ValueError("Invalid experiment_id")
    for field in ("payload_lengths", "algorithms", "channels"):
        if not isinstance(config.get(field), list) or not config[field]:
            raise ValueError(f"{field} must be a nonempty list")
    for value in [config.get("trials", 50), *config["payload_lengths"]]:
        if type(value) is not int or value <= 0:
            raise ValueError("Trials and lengths must be positive integers")
    master_seed = int(config.get("master_seed", 42))
    trials_per_cell = int(config.get("trials", 50))
    payload_policy = str(config.get("payload_policy", "uniform_random"))
    regime = _parse_regime(str(config.get("comparison_regime", "regime_b_complete_codeword")))
    payload_lengths = [int(x) for x in config["payload_lengths"]]
    alg_specs = list(config["algorithms"])
    ch_specs = list(config["channels"])

    if regime == ComparisonRegime.EQUAL_RESOURCE:
        raise ValueError("Use compare for equal-resource analysis; trial rows have no bit budget.")
    if regime == ComparisonRegime.FIXED_WEIGHT and any(c["type"] != "fixed_count" for c in ch_specs):
        raise ValueError("Fixed-weight experiments require fixed_count channels")
    pipeline = CommunicationPipeline()
    trial_records: List[TrialRecord] = []
    t_wall_start = time.perf_counter()

    trial_counter = 0
    for plen in payload_lengths:
        for ch_spec in ch_specs:
            channel_key = json.dumps(ch_spec, sort_keys=True)
            ch_type = str(ch_spec["type"])
            ch_params = dict(ch_spec.get("params", {}))

            for alg_spec in alg_specs:
                alg_id = str(alg_spec["id"])
                alg_params = dict(alg_spec.get("params", {}))
                alg = create_algorithm(alg_id, **alg_params)

                # For persistent Markov channels, keep a dedicated channel instance per cell
                cell_channel = create_channel(ch_type, **ch_params)
                cell_channel_seed = derive_stable_seed(
                    master_seed, "cell_channel", plen, channel_key, ch_type, ch_params, alg.config.to_dict()
                )
                cell_channel_rng = random.Random(cell_channel_seed)
                if hasattr(cell_channel, "reset"):
                    try:
                        cell_channel.reset(seed=cell_channel_seed)
                    except TypeError:
                        pass

                for t_idx in range(1, trials_per_cell + 1):
                    trial_counter += 1
                    # Payload stream is shared across algorithms for the same (plen, channel_key, t_idx)
                    payload_seed = derive_stable_seed(
                        master_seed, "payload", plen, channel_key, t_idx
                    )
                    payload = _generate_payload(plen, payload_policy, random.Random(payload_seed))

                    # Independent deterministic channel seed per trial (order-independent!)
                    trial_seed = derive_stable_seed(
                        master_seed,
                        "trial_channel",
                        regime.value,
                        plen,
                        channel_key,
                        ch_type,
                        ch_params,
                        alg.config.to_dict(),
                        t_idx,
                    )

                    if regime == ComparisonRegime.PAYLOAD_TARGETED:
                        shared_ch_seed = derive_stable_seed(
                            master_seed, "regime_a_shared", plen, channel_key, t_idx
                        )
                        probe = create_channel(ch_type, **ch_params)
                        probe_res = probe.transmit(payload, rng=random.Random(shared_ch_seed))
                        if probe_res.erased:
                            raise ValueError("Erasure cannot be mapped to payload flips")
                        trial_seed = shared_ch_seed
                        enc_preview = alg.encode(payload)
                        mapped_pos = [
                            enc_preview.payload_bit_positions[i]
                            for i in probe_res.effective_corruption_positions
                        ]
                        ch_to_use = ManualChannel(positions=mapped_pos, allow_duplicates=False)
                        run_res = pipeline.run(payload, alg, ch_to_use)
                    elif ch_type == "gilbert_elliott" and ch_params.get("persist_state", True):
                        trial_seed = cell_channel_seed
                        run_res = pipeline.run(payload, alg, cell_channel, rng=cell_channel_rng)
                    else:
                        run_res = pipeline.run(
                            payload, alg, cell_channel, rng=random.Random(trial_seed)
                        )

                    # Placeholder receiver result if erased
                    from core.models import ReceiverResult, ReceiverStatus

                    rx_res = run_res.receiver_result or ReceiverResult(
                        status=ReceiverStatus.INVALID_FRAME,
                        error_indicated=False,
                        decoded_payload=None,
                        failure_reason="Frame erased in channel.",
                    )

                    trial_records.append(
                        TrialRecord(
                            trial_id=trial_counter,
                            experiment_id=experiment_id,
                            algorithm_config=alg.config,
                            payload_length=plen,
                            encoded_length=run_res.encoded_frame.encoded_length,
                            channel_name=ch_type if regime == ComparisonRegime.PAYLOAD_TARGETED else run_res.channel_result.channel_name,
                            channel_config=tuple(sorted(ch_params.items())) if regime == ComparisonRegime.PAYLOAD_TARGETED else run_res.channel_result.channel_config,
                            comparison_regime=regime,
                            trial_seed=trial_seed,
                            receiver_result=rx_res,
                            evaluation_result=run_res.evaluation_result,
                            encode_time_s=run_res.encode_time_s,
                            decode_time_s=run_res.decode_time_s,
                        )
                    )

    wall_elapsed_s = time.perf_counter() - t_wall_start
    aggregated = aggregate_trial_records(trial_records)

    metadata: Dict[str, Any] = {
        "experiment_id": experiment_id,
        "description": config.get("description", ""),
        "schema_version": config.get("schema_version", "1.0"),
        "software_version": CRS_SOFTWARE_VERSION,
        "git_commit": _get_git_commit(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "dependencies": _get_dependency_versions(),
        "master_seed": master_seed,
        "seed_derivation_policy": "SHA-256 over (master_seed, stream_role, parameters, trial_index); order-independent.",
        "comparison_regime": regime.value,
        "total_trials_executed": len(trial_records),
        "wall_elapsed_s": round(wall_elapsed_s, 4),
        "executed_utc": datetime.now(timezone.utc).isoformat(),
        "status": "COMPLETED",
        "metric_definitions": {
            "detection_rate_given_corruption": "corrupted_error_indicated / corrupted_frames (None if corrupted_frames == 0)",
            "undetected_frame_corruption_rate": "undetected_frame_corruptions / corrupted_frames",
            "false_alarm_rate_given_clean": "false_alarms / clean_frames",
            "payload_recovery_rate": "correct_payload_recoveries / trials",
            "residual_payload_corruption_rate": "accepted incorrect payloads / trials",
            "zero_miss_95_upper_bound": "1 - 0.05^(1/N) for independent Bernoulli trials when 0 misses observed",
        },
    }

    written_files: Dict[str, str] = {}
    if write_outputs:
        target_dir = Path(
            output_dir
            if output_dir is not None
            else config.get("output_dir", os.path.join(PROJECT_ROOT, "experiments", "results", experiment_id))
        )
        if not target_dir.is_absolute():
            target_dir = Path(PROJECT_ROOT) / target_dir
        target_dir.mkdir(parents=True, exist_ok=True)

        cfg_path = target_dir / "config.json"
        meta_path = target_dir / "metadata.json"
        raw_path = target_dir / "raw_trials.csv"
        agg_path = target_dir / "aggregated_metrics.csv"
        sum_path = target_dir / "summary.md"

        cfg_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
        meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

        if trial_records:
            flat_rows = [r.to_flat_dict() for r in trial_records]
            with open(raw_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=list(flat_rows[0].keys()))
                writer.writeheader()
                writer.writerows(flat_rows)

        if aggregated:
            agg_flat = []
            for row in aggregated:
                item = dict(row)
                item["algorithm_params"] = json.dumps(item["algorithm_params"], sort_keys=True)
                item["channel_config"] = json.dumps(item["channel_config"], sort_keys=True)
                agg_flat.append(item)
            with open(agg_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=list(agg_flat[0].keys()))
                writer.writeheader()
                writer.writerows(agg_flat)

        # Human-readable Markdown summary
        md_lines = [
            f"# CRS Experiment Summary: {experiment_id}",
            "",
            f"- **Description:** {config.get('description', 'N/A')}",
            f"- **Comparison Regime:** `{regime.value}`",
            f"- **Master Seed:** `{master_seed}` (SHA-256 deterministic per-trial derivation)",
            f"- **Total Trials:** {len(trial_records):,} (wall time: {wall_elapsed_s:.3f}s)",
            f"- **Git Commit:** `{metadata['git_commit']}`",
            f"- **Python:** `{metadata['python_version']}`",
            "",
            "| Algorithm | Channel | Payload (bits) | Trials | Corrupted | Det Rate | 95% Wilson CI | Corrected | Miscorrected | Undetected |",
            "|---|---|---:|---:|---:|---:|---|---:|---:|---:|",
        ]
        for row in aggregated:
            dr = (
                f"{row['detection_rate_given_corruption'] * 100:.2f}%"
                if row["detection_rate_given_corruption"] is not None
                else "N/A"
            )
            ci = (
                f"[{row['detection_ci_lower'] * 100:.1f}%, {row['detection_ci_upper'] * 100:.1f}%]"
                if row["detection_ci_lower"] is not None
                else "N/A"
            )
            md_lines.append(
                f"| {row['algorithm_id']} | {row['channel_name']} ({row['channel_config']}) "
                f"| {row['payload_length']} | {row['trials']} | {row['corrupted_frames']} "
                f"| {dr} | {ci} | {row['successful_corrections']} | {row['miscorrections']} "
                f"| {row['undetected_frame_corruptions']} |"
            )
        sum_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

        written_files = {
            "output_dir": str(target_dir),
            "config": str(cfg_path),
            "metadata": str(meta_path),
            "raw_trials": str(raw_path),
            "aggregated_metrics": str(agg_path),
            "summary": str(sum_path),
        }

    if verbose:
        print(
            f"[CRS Experiment] {experiment_id}: {len(trial_records):,} trials completed in {wall_elapsed_s:.2f}s."
        )

    return {
        "experiment_id": experiment_id,
        "metadata": metadata,
        "aggregated_metrics": aggregated,
        "total_trials": len(trial_records),
        "files": written_files,
    }


# ======================================================================
# BACKWARD-COMPATIBLE LEGACY EXPERIMENT RUNNER
# ======================================================================


def generate_binary_data(size: int, rng: Optional[random.Random] = None) -> str:
    gen = rng if rng is not None else random
    return "".join(gen.choice("01") for _ in range(size))


def run_single_config(
    technique: str,
    error_type: str,
    data_size: int,
    error_amount: int,
    trials: int,
    seed: int = 42,
) -> List[Dict[str, Any]]:
    rng = random.Random(derive_stable_seed(seed, technique, error_type, data_size, error_amount))
    results = []
    for trial_idx in range(1, trials + 1):
        data = generate_binary_data(data_size, rng=rng)
        sim_res = simulate(
            data=data,
            technique=technique,
            error_type=error_type,
            error_amount=error_amount,
            rng=rng,
        )
        results.append(
            {
                "technique": technique,
                "error_type": error_type,
                "data_size": data_size,
                "error_amount": error_amount,
                "trial": trial_idx,
                "errors_injected": sim_res["errors_injected"],
                "error_detected": sim_res["error_detected"],
                "is_valid": sim_res["is_valid"],
                "processing_time": sim_res["processing_time"],
                "overhead_bits": sim_res["overhead_bits"],
                "overhead_percentage": sim_res["overhead_percentage"],
            }
        )
    return results


def run_all_experiments(
    techniques: Optional[List[str]] = None,
    data_sizes: Optional[List[int]] = None,
    multi_error_amounts: Optional[List[int]] = None,
    burst_lengths: Optional[List[int]] = None,
    include_clean: bool = True,
    trials: int = 200,
    output_file: str = "runtime/legacy_experiment_results.csv",
    seed: int = 42,
    verbose: bool = True,
) -> List[Dict[str, Any]]:
    if techniques is None:
        techniques = ["VRC / Parity", "LRC", "Checksum", "CRC"]
    if data_sizes is None:
        data_sizes = [32, 64, 128, 256, 512]
    if multi_error_amounts is None:
        multi_error_amounts = [1, 2, 3, 4, 5, 8]
    if burst_lengths is None:
        burst_lengths = [2, 4, 8, 16]

    all_results: List[Dict[str, Any]] = []
    for tech in techniques:
        if include_clean:
            for sz in data_sizes:
                all_results.extend(run_single_config(tech, "clean", sz, 0, trials, seed=seed))
        for sz in data_sizes:
            all_results.extend(run_single_config(tech, "single", sz, 1, trials, seed=seed))
        ref_size = 128 if 128 in data_sizes else data_sizes[0]
        for err_cnt in multi_error_amounts:
            all_results.extend(run_single_config(tech, "multiple", ref_size, err_cnt, trials, seed=seed))
        for b_len in burst_lengths:
            all_results.extend(run_single_config(tech, "burst", ref_size, b_len, trials, seed=seed))

    out_dir = os.path.dirname(os.path.abspath(output_file))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    fieldnames = [
        "technique",
        "error_type",
        "data_size",
        "error_amount",
        "trial",
        "errors_injected",
        "error_detected",
        "is_valid",
        "processing_time",
        "overhead_bits",
        "overhead_percentage",
    ]
    with open(output_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(all_results)
    if verbose:
        print(f"Saved {len(all_results):,} trials to {output_file}.")
    return all_results
