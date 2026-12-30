"""Backend Adapter connecting Flask routes to CRS Core, Channels, Protocols, and Labs.

Enforces bounded input sizes for web requests and clean JSON serialization.
"""

from __future__ import annotations

import os
import random
import sys
from typing import Any, Dict, List, Optional, Tuple

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from algorithms import create_algorithm, list_algorithms
from algorithms.checksum import format_checksum_working
from algorithms.crc import CRC_POLYNOMIALS, STANDARD_CRC_CONFIGS, format_crc_working
from algorithms.hamming import format_hamming_working
from algorithms.lrc import format_lrc_working
from algorithms.parity import format_vrc_working
from algorithms.secded import format_secded_working
from algorithms.two_dim_parity import encode_2d_parity, format_2d_matrix_display
from core.channel import create_channel
from core.history import history_manager
from core.models import ComparisonRegime
from core.validation import ascii_to_bits, utf8_to_bits, validate_binary_string
from integrity.integrity_comparison import run_integrity_laboratory
from protocols.protocol_metrics import compare_reliability_strategies
from protocols.stop_and_wait import ScriptedChannel, StopAndWaitConfig, StopAndWaitSimulator
from simulation.binary_symmetric import BinarySymmetricChannel
from simulation.gilbert_elliott import GilbertElliottChannel
from simulation.simulator import (
    compare_all_techniques,
    compare_crs_algorithms,
    run_crs_simulation,
    simulate,
)

MAX_WEB_PAYLOAD_BITS = 4096


def validate_binary_string_web(data: str) -> Tuple[bool, str]:
    try:
        validate_binary_string((data or "").strip(), allow_empty=False, max_bits=MAX_WEB_PAYLOAD_BITS)
        return True, ""
    except (TypeError, ValueError) as exc:
        return False, str(exc)


# Alias for legacy imports
validate_binary_string_legacy = validate_binary_string_web


def text_to_binary(text: str, mode: str = "ascii") -> str:
    if mode.lower() == "utf8":
        return utf8_to_bits(text, max_bits=MAX_WEB_PAYLOAD_BITS)
    return ascii_to_bits(text, max_bits=MAX_WEB_PAYLOAD_BITS)


def parse_input_data(
    user_input: str,
    default: str = "1011011011001100",
    encoding: str = "auto",
) -> Dict[str, Any]:
    raw = (user_input or "").strip()
    if not raw:
        return {
            "data": default,
            "length": len(default),
            "source_type": "default",
            "message": f"Using default payload ({len(default)} bits).",
        }
    if encoding == "binary" or (encoding == "auto" and all(c in "01" for c in raw)):
        validate_binary_string(raw, allow_empty=False, max_bits=MAX_WEB_PAYLOAD_BITS)
        return {
            "data": raw,
            "length": len(raw),
            "source_type": "binary",
            "message": f"Valid binary payload ({len(raw)} bits).",
        }
    if encoding == "auto" and raw.lower() in ("r", "random"):
        random_bits = "".join(random.choice("01") for _ in range(16))
        return {
            "data": random_bits,
            "length": len(random_bits),
            "source_type": "random",
            "message": f"Generated random 16-bit payload: {random_bits}",
        }
    mode = "utf8" if encoding == "utf8" else "ascii"
    converted = text_to_binary(raw, mode=mode)
    return {
        "data": converted,
        "length": len(converted),
        "source_type": mode,
        "original_text": raw,
        "message": f"Converted {mode.upper()} text ({len(raw)} chars) to {len(converted)}-bit binary.",
    }


def sanitize_for_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [sanitize_for_json(x) for x in obj]
    if hasattr(obj, "item"):
        return obj.item()
    if isinstance(obj, float) and (obj != obj):
        return None
    return obj


# ======================================================================
# CRS v1.0 TYPED LAB ADAPTERS
# ======================================================================


def run_crs_web_simulation(payload_dict: Dict[str, Any]) -> Dict[str, Any]:
    raw_data = str(payload_dict.get("data", "")).strip()
    ok, err = validate_binary_string_web(raw_data)
    if not ok:
        return {"success": False, "error": err}

    alg_id = str(payload_dict.get("algorithm_id", "crc_edu"))
    alg_params = dict(payload_dict.get("algorithm_params") or {})
    ch_type = str(payload_dict.get("channel_type", "single"))
    ch_params = dict(payload_dict.get("channel_params") or {})
    seed = payload_dict.get("seed")
    if seed is not None and str(seed).strip() != "":
        seed = int(seed)
    else:
        seed = None

    try:
        res = run_crs_simulation(
            payload=raw_data,
            algorithm_id=alg_id,
            algorithm_params=alg_params,
            channel_type=ch_type,
            channel_params=ch_params,
            seed=seed,
        )
        d = res.to_dict()
        ev = res.evaluation_result
        history_manager.add_simulation(
            {
                "original_data": raw_data,
                "payload_length": len(raw_data),
                "technique": res.algorithm_name,
                "error_type": res.channel_result.channel_name,
                "errors_injected": ev.effective_error_count,
                "flipped_indices": list(res.channel_result.effective_corruption_positions),
                "is_valid": ev.frame_accepted,
                "error_detected": ev.error_indicated,
                "overhead_bits": ev.redundancy_bits + ev.padding_bits,
                "overhead_percentage": round(ev.overhead_ratio * 100.0, 2),
                "processing_time": res.encode_time_s + res.decode_time_s,
            }
        )
        return {"success": True, "result": sanitize_for_json(d)}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def run_crs_web_comparison(payload_dict: Dict[str, Any]) -> Dict[str, Any]:
    raw_data = str(payload_dict.get("data", "")).strip()
    ok, err = validate_binary_string_web(raw_data)
    if not ok:
        return {"success": False, "error": err}

    regime_raw = str(payload_dict.get("regime", "regime_b_complete_codeword")).lower()
    regime_map = {
        "a": ComparisonRegime.PAYLOAD_TARGETED,
        "regime_a_payload_targeted": ComparisonRegime.PAYLOAD_TARGETED,
        "b": ComparisonRegime.COMPLETE_CODEWORD,
        "regime_b_complete_codeword": ComparisonRegime.COMPLETE_CODEWORD,
        "c": ComparisonRegime.FIXED_WEIGHT,
        "regime_c_fixed_weight": ComparisonRegime.FIXED_WEIGHT,
        "d": ComparisonRegime.EQUAL_RESOURCE,
        "regime_d_equal_resource": ComparisonRegime.EQUAL_RESOURCE,
    }
    regime = regime_map.get(regime_raw, ComparisonRegime.COMPLETE_CODEWORD)
    ch_type = str(payload_dict.get("channel_type", "fixed_count"))
    ch_params = dict(payload_dict.get("channel_params") or {"count": 2})
    seed = int(payload_dict.get("seed", 42))
    bit_budget = min(max(int(payload_dict.get("bit_budget", 1024)), 64), 16384)

    try:
        res = compare_crs_algorithms(
            payload=raw_data,
            regime=regime,
            channel_type=ch_type,
            channel_params=ch_params,
            master_seed=seed,
            bit_budget=bit_budget,
        )
        return {"success": True, **sanitize_for_json(res)}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def run_crs_web_trace(payload_dict: Dict[str, Any]) -> Dict[str, Any]:
    raw_data = str(payload_dict.get("data", "1011001")).strip()
    ok, err = validate_binary_string_web(raw_data)
    if not ok:
        return {"success": False, "error": err}
    alg_id = str(payload_dict.get("algorithm_id", "crc_edu"))
    alg_params = dict(payload_dict.get("algorithm_params") or {})
    try:
        alg = create_algorithm(alg_id, **alg_params)
        trace_data = alg.trace(raw_data)
        metrics = alg.code_metrics(len(raw_data))
        return {
            "success": True,
            "algorithm_id": alg.algorithm_id,
            "display_name": alg.display_name,
            "metrics": sanitize_for_json(metrics),
            "trace": sanitize_for_json(trace_data),
        }
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def run_crs_channel_lab(payload_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Run stochastic channel exploration (BSC or Gilbert-Elliott) with bounded frames."""
    ch_type = str(payload_dict.get("channel_type", "gilbert_elliott")).lower()
    frame_len = min(max(int(payload_dict.get("frame_length", 64)), 8), 512)
    num_frames = min(max(int(payload_dict.get("num_frames", 20)), 1), 200)
    seed = int(payload_dict.get("seed", 42))
    sample_frame = "10101010" * ((frame_len + 7) // 8)
    sample_frame = sample_frame[:frame_len]

    try:
        if ch_type == "bsc":
            p = float(payload_dict.get("p", 0.05))
            ch = BinarySymmetricChannel(p=p, seed=seed)
            error_counts = []
            first_trace = []
            for i in range(num_frames):
                r = ch.transmit(sample_frame)
                error_counts.append(r.effective_error_count)
                if i == 0:
                    first_trace = list(r.effective_corruption_positions)
            total_bits = frame_len * num_frames
            total_flips = sum(error_counts)
            return {
                "success": True,
                "channel_type": "bsc",
                "theoretical": ch.theoretical_summary(frame_len),
                "observed": {
                    "frames": num_frames,
                    "total_bits": total_bits,
                    "total_flips": total_flips,
                    "observed_ber": round(total_flips / total_bits, 6),
                    "corrupted_frames": sum(1 for c in error_counts if c > 0),
                    "mean_errors_per_frame": round(total_flips / num_frames, 3),
                    "error_counts_per_frame": error_counts,
                    "first_frame_flipped_positions": first_trace,
                },
            }

        # Gilbert-Elliott
        alpha = float(payload_dict.get("alpha", 0.05))
        beta = float(payload_dict.get("beta", 0.25))
        p_good = float(payload_dict.get("p_good", 0.002))
        p_bad = float(payload_dict.get("p_bad", 0.30))
        ge = GilbertElliottChannel(
            alpha=alpha,
            beta=beta,
            p_good=p_good,
            p_bad=p_bad,
            persist_state=bool(payload_dict.get("persist_state", True)),
            seed=seed,
        )
        error_counts = []
        first_states: List[str] = []
        first_flips: List[int] = []
        for i in range(num_frames):
            r = ge.transmit(sample_frame)
            error_counts.append(r.effective_error_count)
            if i == 0:
                first_states = list(r.channel_state_trace or ())
                first_flips = list(r.effective_corruption_positions)
        return {
            "success": True,
            "channel_type": "gilbert_elliott",
            "occupancy": sanitize_for_json(ge.occupancy_report()),
            "observed": {
                "frames": num_frames,
                "frame_length": frame_len,
                "error_counts_per_frame": error_counts,
                "first_frame_states": first_states,
                "first_frame_flipped_positions": first_flips,
            },
        }
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def run_crs_arq_lab(payload_dict: Dict[str, Any]) -> Dict[str, Any]:
    scenario = str(payload_dict.get("scenario", "stochastic")).lower()
    num_frames = min(max(int(payload_dict.get("num_frames", 5)), 1), 30)
    payload_bits = str(payload_dict.get("payload", "1011001111001100")).strip()
    ok, err = validate_binary_string_web(payload_bits)
    if not ok:
        return {"success": False, "error": err}
    seed = int(payload_dict.get("seed", 42))
    alg_id = str(payload_dict.get("algorithm_id", "crc_std"))
    alg_params = dict(payload_dict.get("algorithm_params") or ({"preset": "CRC-16/IBM-3740"} if alg_id == "crc_std" else {}))

    cfg = StopAndWaitConfig(
        link_rate_bps=float(payload_dict.get("link_rate_bps", 100_000.0)),
        propagation_delay_s=float(payload_dict.get("propagation_delay_s", 0.010)),
        timeout_s=float(payload_dict.get("timeout_s", 0.050)),
        max_retries=min(max(int(payload_dict.get("max_retries", 5)), 0), 15),
    )

    payloads = [payload_bits for _ in range(num_frames)]
    try:
        alg = create_algorithm(alg_id, **alg_params)
        if scenario == "clean":
            fwd, fb = create_channel("clean"), create_channel("clean")
        elif scenario == "frame_corruption_retry":
            fwd = ScriptedChannel([{"mode": "flip", "positions": [5]}, {"mode": "clean"}])
            fb = create_channel("clean")
        elif scenario == "frame_loss":
            fwd = ScriptedChannel([{"mode": "erasure"}, {"mode": "clean"}])
            fb = create_channel("clean")
        elif scenario == "ack_loss_duplicate":
            fwd = create_channel("clean")
            fb = ScriptedChannel([{"mode": "erasure"}, {"mode": "clean"}])
        elif scenario == "ack_corruption":
            fwd = create_channel("clean")
            fb = ScriptedChannel([{"mode": "flip", "positions": [2]}, {"mode": "clean"}])
        elif scenario == "retry_exhaustion":
            fwd = ScriptedChannel([{"mode": "erasure"}] * (cfg.max_retries + 2))
            fb = create_channel("clean")
            payloads = payloads[:1]
        else:
            fwd_type = str(payload_dict.get("forward_channel", "bsc"))
            fwd_p = dict(payload_dict.get("forward_params") or {"p": 0.01})
            fb_type = str(payload_dict.get("feedback_channel", "clean"))
            fb_p = dict(payload_dict.get("feedback_params") or {})
            fwd = create_channel(fwd_type, **fwd_p)
            fb = create_channel(fb_type, **fb_p)

        sim = StopAndWaitSimulator(
            data_algorithm=alg,
            forward_channel=fwd,
            feedback_channel=fb,
            config=cfg,
            seed=seed,
        )
        res = sim.run(payloads)
        return {"success": True, **sanitize_for_json(res)}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def run_crs_strategy_comparison(payload_dict: Dict[str, Any]) -> Dict[str, Any]:
    num_frames = min(max(int(payload_dict.get("num_frames", 15)), 1), 50)
    payload_bits = str(payload_dict.get("payload", "10110011" * 4)).strip()
    ok, err = validate_binary_string_web(payload_bits)
    if not ok:
        return {"success": False, "error": err}
    seed = int(payload_dict.get("seed", 42))
    fwd_type = str(payload_dict.get("forward_channel", "bsc"))
    fwd_params = dict(payload_dict.get("forward_params") or {"p": 0.008})
    cfg = StopAndWaitConfig(
        link_rate_bps=float(payload_dict.get("link_rate_bps", 100_000.0)),
        propagation_delay_s=float(payload_dict.get("propagation_delay_s", 0.010)),
        timeout_s=float(payload_dict.get("timeout_s", 0.050)),
        max_retries=min(max(int(payload_dict.get("max_retries", 5)), 0), 10),
    )
    try:
        res = compare_reliability_strategies(
            [payload_bits] * num_frames,
            forward_channel_type=fwd_type,
            forward_channel_params=fwd_params,
            config=cfg,
            seed=seed,
        )
        return {"success": True, **sanitize_for_json(res)}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def run_crs_integrity_web(payload_dict: Dict[str, Any]) -> Dict[str, Any]:
    msg = str(payload_dict.get("message", "Transfer $100 to Account #4021"))[:512]
    tamp = str(payload_dict.get("tampered", "Transfer $999 to Account #9999"))[:512]
    if not msg:
        return {"success": False, "error": "Original message cannot be empty."}
    res = run_integrity_laboratory(message_text=msg, tampered_text=tamp)
    return {"success": True, **sanitize_for_json(res)}


# ======================================================================
# BACKWARD-COMPATIBLE LEGACY ADAPTERS
# ======================================================================


def run_simulation(
    data: str,
    technique: str = "CRC",
    error_type: str = "single",
    error_amount: Any = 1,
    crc_generator: str = "100000111",
    checksum_word_size: int = 8,
    positions: Optional[List[int]] = None,
) -> Dict[str, Any]:
    valid, err_msg = validate_binary_string_web(data)
    if not valid:
        return {"success": False, "error": err_msg}

    error_type = error_type.lower().strip()
    valid_error_types = [
        "clean", "single", "multiple", "burst", "consecutive_burst",
        "multiple_burst", "manual", "bsc", "gilbert_elliott",
    ]
    if error_type not in valid_error_types:
        return {"success": False, "error": f"Invalid error model '{error_type}'."}

    parsed_amount: Any = error_amount
    if error_type == "clean":
        parsed_amount = 0
    elif error_type == "single":
        parsed_amount = 1
    elif error_type == "manual":
        if positions is not None:
            parsed_amount = positions
        elif isinstance(error_amount, list):
            parsed_amount = error_amount
        else:
            parsed_amount = [int(p.strip()) for p in str(error_amount).split(",") if p.strip().isdigit()]
        if not parsed_amount:
            return {"success": False, "error": "At least one bit position must be specified."}

    try:
        sim_result = simulate(
            data=data,
            technique=technique,
            error_type=error_type,
            error_amount=parsed_amount,
            crc_generator=crc_generator,
            checksum_word_size=checksum_word_size,
            forced_indices=positions if error_type == "manual" and positions else None,
        )
        history_manager.add_simulation(sim_result)
        return {"success": True, "result": sanitize_for_json(sim_result)}
    except Exception as exc:
        return {"success": False, "error": f"Backend simulation error: {exc}"}


def run_comparison(data: str, error_type: str = "single", error_amount: Any = 1) -> Dict[str, Any]:
    valid, err_msg = validate_binary_string_web(data)
    if not valid:
        return {"success": False, "error": err_msg}
    try:
        comp_results = compare_all_techniques(data=data, error_type=error_type, error_amount=error_amount)
        sanitized = sanitize_for_json(comp_results)
        return {"success": True, "results": sanitized, "count": len(sanitized)}
    except Exception as exc:
        return {"success": False, "error": f"Backend comparison error: {exc}"}


def get_algorithm_working(
    data: str,
    technique: str = "all",
    crc_generator: str = "100000111",
    checksum_word_size: int = 16,
    parity_mode: str = "even",
) -> Dict[str, Any]:
    valid, err_msg = validate_binary_string_web(data)
    if not valid:
        return {"success": False, "error": err_msg}

    tech_lower = technique.lower().strip()
    traces: Dict[str, Any] = {}
    try:
        if tech_lower in ("vrc", "parity", "vrc / parity", "all"):
            traces["vrc"] = {"name": "Vertical Redundancy Check (VRC)", "raw_text": format_vrc_working(data, mode=parity_mode)}
        if tech_lower in ("lrc", "all"):
            traces["lrc"] = {"name": "Longitudinal Redundancy Check (LRC)", "raw_text": format_lrc_working(data, block_size=8)}
        if tech_lower in ("2d", "two_dim_parity", "all"):
            _, d2 = encode_2d_parity(data, col_size=8)
            traces["two_dim_parity"] = {"name": "Two-Dimensional Parity", "raw_text": format_2d_matrix_display(d2)}
        if tech_lower in ("checksum", "internet_checksum", "all"):
            traces["checksum"] = {"name": f"Internet Checksum ({checksum_word_size}-bit)", "raw_text": format_checksum_working(data, word_size=checksum_word_size)}
        if tech_lower in ("crc", "crc_edu", "all"):
            traces["crc"] = {"name": "Educational CRC (GF(2))", "raw_text": format_crc_working(data, generator=crc_generator)}
        if tech_lower in ("hamming", "hamming74", "all"):
            traces["hamming"] = {"name": "Hamming (7,4)", "raw_text": format_hamming_working(data)}
        if tech_lower in ("secded", "all"):
            traces["secded"] = {"name": "Extended Hamming (8,4) SECDED", "raw_text": format_secded_working(data)}
        return {"success": True, "data": data, "traces": sanitize_for_json(traces)}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


def get_available_crc_polynomials() -> Dict[str, Any]:
    std = {
        k: {
            "width": v.width,
            "poly": hex(v.poly),
            "init": hex(v.init),
            "refin": v.refin,
            "refout": v.refout,
            "xorout": hex(v.xorout),
            "check": hex(v.check),
        }
        for k, v in STANDARD_CRC_CONFIGS.items()
    }
    return sanitize_for_json({"educational": CRC_POLYNOMIALS, "standardized": std})


def get_overview_statistics() -> Dict[str, Any]:
    return sanitize_for_json(history_manager.get_summary())


def get_simulation_history(limit: int = 50) -> List[Dict[str, Any]]:
    return sanitize_for_json(history_manager.get_all(limit=limit))


def get_algorithm_catalog() -> List[Dict[str, Any]]:
    return sanitize_for_json(list_algorithms())
