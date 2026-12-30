"""Dedicated Computational Benchmark Suite for CRS (Specification Section 47).

Methodology:
- Uses `time.perf_counter_ns()` for wall-clock execution timing.
- Separates payload/frame setup time from measured operations.
- Includes explicit warm-up iterations before measurement.
- Uses repeated runs and reports median, mean, and IQR/std variability.
- Measures memory allocation peaks with `tracemalloc` where meaningful.
- Compares ONLY mathematically equivalent functions when reporting optimization
  speedups (e.g., CRC-32/ISO-HDLC bitwise vs table-driven vs C `binascii.crc32`).
- Explicitly distinguishes Python software processing throughput from physical
  network/hardware throughput.
"""

from __future__ import annotations

import binascii
import json
import os
import platform
import random
import statistics
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from algorithms import create_algorithm
from algorithms.crc import (
    STANDARD_CRC_CONFIGS,
    crc_bitwise,
    crc_encode,
    crc_table_driven,
)
from core.validation import bytes_to_bits
from experiments.experiment_runner import run_experiment_from_config
from traffic.packet_parser import generate_synthetic_pcap_suite, inspect_capture_file


def _measure_callable(
    fn: Callable[[], Any],
    *,
    warmup: int = 5,
    repeats: int = 30,
    inner_iters: int = 1,
) -> Dict[str, float]:
    for _ in range(warmup):
        fn()

    samples_ns: List[float] = []
    for _ in range(repeats):
        t0 = time.perf_counter_ns()
        for _ in range(inner_iters):
            fn()
        t1 = time.perf_counter_ns()
        samples_ns.append((t1 - t0) / inner_iters)

    samples_us = [s / 1000.0 for s in samples_ns]
    med = statistics.median(samples_us)
    mean = statistics.fmean(samples_us)
    std = statistics.stdev(samples_us) if len(samples_us) >= 2 else 0.0
    return {
        "median_us": round(med, 3),
        "mean_us": round(mean, 3),
        "std_us": round(std, 3),
        "min_us": round(min(samples_us), 3),
        "max_us": round(max(samples_us), 3),
        "repeats": repeats,
        "inner_iters": inner_iters,
    }


def _measure_peak_memory_bytes(fn: Callable[[], Any]) -> int:
    tracemalloc.start()
    try:
        fn()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return int(peak)


def benchmark_algorithms(
    payload_sizes_bits: List[int] = [64, 512, 2048],
    *,
    repeats: int = 20,
) -> List[Dict[str, Any]]:
    """Measure encoding and decoding/verification latency & throughput across all 8 algorithms."""
    rng = random.Random(2026)
    alg_specs = [
        ("vrc", {"mode": "even"}),
        ("lrc", {"block_size": 8}),
        ("two_dim_parity", {"col_size": 8, "correction_mode": False}),
        ("internet_checksum", {"word_size": 16}),
        ("crc_edu", {"generator": "100000111"}),
        ("crc_std", {"preset": "CRC-32/ISO-HDLC", "implementation": "table"}),
        ("hamming74", {}),
        ("secded", {}),
    ]

    results: List[Dict[str, Any]] = []
    for sz in payload_sizes_bits:
        payload = "".join("1" if rng.random() < 0.5 else "0" for _ in range(sz))
        for aid, params in alg_specs:
            alg = create_algorithm(aid, **params)
            encoded = alg.encode(payload)
            tx_frame = encoded.to_transmitted_frame()

            enc_stats = _measure_callable(lambda: alg.encode(payload), repeats=repeats, inner_iters=5)
            dec_stats = _measure_callable(lambda: alg.decode(tx_frame), repeats=repeats, inner_iters=5)
            peak_mem = _measure_peak_memory_bytes(lambda: alg.encode(payload))

            enc_mbps = (sz / (enc_stats["median_us"] * 1e-6)) / 1e6 if enc_stats["median_us"] > 0 else 0.0
            dec_mbps = (
                (encoded.encoded_length / (dec_stats["median_us"] * 1e-6)) / 1e6
                if dec_stats["median_us"] > 0
                else 0.0
            )
            results.append(
                {
                    "algorithm_id": aid,
                    "display_name": alg.display_name,
                    "payload_bits": sz,
                    "encoded_bits": encoded.encoded_length,
                    "encode_median_us": enc_stats["median_us"],
                    "encode_std_us": enc_stats["std_us"],
                    "decode_median_us": dec_stats["median_us"],
                    "decode_std_us": dec_stats["std_us"],
                    "encode_throughput_mbps_python": round(enc_mbps, 3),
                    "decode_throughput_mbps_python": round(dec_mbps, 3),
                    "encode_peak_memory_bytes": peak_mem,
                }
            )
    return results


def benchmark_equivalent_crc_variants(
    byte_sizes: List[int] = [64, 512, 4096],
    *,
    repeats: int = 25,
) -> List[Dict[str, Any]]:
    """Compare mathematically equivalent CRC implementations apples-to-apples (RQ9).

    1. CRC-32/ISO-HDLC: `crc_bitwise` vs `crc_table_driven` vs stdlib C `binascii.crc32`.
    2. CRC-8/SMBUS (Init=0, Ref=False, XorOut=0): Educational bit-string `crc_encode`
       vs byte-oriented `crc_bitwise` vs `crc_table_driven` (exact same poly 0x07!).
    """
    rng = random.Random(31415)
    p32 = STANDARD_CRC_CONFIGS["CRC-32/ISO-HDLC"]
    p8 = STANDARD_CRC_CONFIGS["CRC-8/SMBUS"]
    rows: List[Dict[str, Any]] = []

    for nbytes in byte_sizes:
        data = bytes(rng.randrange(256) for _ in range(nbytes))
        bits = bytes_to_bits(data)

        # Verify exact equivalence before timing!
        v_bit32 = crc_bitwise(data, p32)
        v_tab32 = crc_table_driven(data, p32)
        v_c32 = binascii.crc32(data) & 0xFFFFFFFF
        assert v_bit32 == v_tab32 == v_c32

        t_bit32 = _measure_callable(lambda: crc_bitwise(data, p32), repeats=repeats, inner_iters=2)
        t_tab32 = _measure_callable(lambda: crc_table_driven(data, p32), repeats=repeats, inner_iters=5)
        t_c32 = _measure_callable(lambda: binascii.crc32(data) & 0xFFFFFFFF, repeats=repeats, inner_iters=50)

        rows.append(
            {
                "family": "CRC-32/ISO-HDLC",
                "payload_bytes": nbytes,
                "bitwise_median_us": t_bit32["median_us"],
                "table_median_us": t_tab32["median_us"],
                "binascii_c_median_us": t_c32["median_us"],
                "table_vs_bitwise_speedup": round(
                    t_bit32["median_us"] / t_tab32["median_us"], 2
                )
                if t_tab32["median_us"] > 0
                else None,
                "c_vs_table_speedup": round(
                    t_tab32["median_us"] / t_c32["median_us"], 2
                )
                if t_c32["median_us"] > 0
                else None,
            }
        )

        # Equivalent CRC-8/SMBUS comparison (only for smaller sizes so educational bit-string stays fast)
        if nbytes <= 512:
            v_bit8 = crc_bitwise(data, p8)
            v_tab8 = crc_table_driven(data, p8)
            v_edu8 = int(crc_encode(bits, "100000111")[-8:], 2)
            assert v_bit8 == v_tab8 == v_edu8

            t_edu8 = _measure_callable(lambda: crc_encode(bits, "100000111"), repeats=min(repeats, 10), inner_iters=1)
            t_bit8 = _measure_callable(lambda: crc_bitwise(data, p8), repeats=repeats, inner_iters=2)
            t_tab8 = _measure_callable(lambda: crc_table_driven(data, p8), repeats=repeats, inner_iters=5)
            rows.append(
                {
                    "family": "CRC-8/SMBUS (equivalent zero-init poly)",
                    "payload_bytes": nbytes,
                    "educational_bitstring_median_us": t_edu8["median_us"],
                    "bitwise_median_us": t_bit8["median_us"],
                    "table_median_us": t_tab8["median_us"],
                    "table_vs_educational_speedup": round(
                        t_edu8["median_us"] / t_tab8["median_us"], 2
                    )
                    if t_tab8["median_us"] > 0
                    else None,
                }
            )
    return rows


def benchmark_system_workflows() -> Dict[str, Any]:
    """Measure experiment throughput (trials/sec) and streaming PCAP throughput (packets/sec)."""
    smoke_cfg = PROJECT_ROOT / "experiments" / "configurations" / "smoke_test.json"
    t0 = time.perf_counter()
    exp_res = run_experiment_from_config(smoke_cfg, write_outputs=False, verbose=False)
    exp_dt = time.perf_counter() - t0
    trials_per_s = exp_res["total_trials"] / exp_dt if exp_dt > 0 else 0.0

    fixture = PROJECT_ROOT / "tests" / "fixtures" / "synthetic_suite.pcap"
    if not fixture.exists():
        generate_synthetic_pcap_suite(fixture)
    pkt_stats = _measure_callable(
        lambda: inspect_capture_file(fixture, max_packets=100),
        warmup=2,
        repeats=10,
        inner_iters=1,
    )
    pkts_per_s = (9.0 / (pkt_stats["median_us"] * 1e-6)) if pkt_stats["median_us"] > 0 else 0.0

    return {
        "experiment_smoke_trials": exp_res["total_trials"],
        "experiment_wall_s": round(exp_dt, 4),
        "experiment_throughput_trials_per_s": round(trials_per_s, 1),
        "pcap_suite_packets": 9,
        "pcap_parse_and_audit_median_us": pkt_stats["median_us"],
        "pcap_throughput_packets_per_s": round(pkts_per_s, 1),
    }


def run_all_benchmarks(
    *,
    quick: bool = False,
    output_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute complete CRS benchmark suite and persist actual measurements."""
    payload_sizes = [64, 512] if quick else [64, 512, 2048]
    byte_sizes = [64, 512] if quick else [64, 512, 4096]
    repeats = 10 if quick else 20

    report: Dict[str, Any] = {
        "benchmark_suite": "CRS Computational Performance Benchmarks",
        "executed_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor(),
        },
        "configuration": {
            "quick": quick,
            "payload_sizes_bits": payload_sizes,
            "crc_byte_sizes": byte_sizes,
            "repeats": repeats,
        },
        "disclaimer": (
            "Measurements reflect CPython software execution on the local host and must NOT "
            "be interpreted as physical hardware or wire-speed network performance."
        ),
        "algorithm_benchmarks": benchmark_algorithms(payload_sizes, repeats=repeats),
        "equivalent_crc_benchmarks": benchmark_equivalent_crc_variants(byte_sizes, repeats=repeats),
        "workflow_benchmarks": benchmark_system_workflows(),
    }

    target = output_path or (PROJECT_ROOT / "benchmarks" / "results" / "latest_benchmark.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["saved_to"] = str(target.relative_to(PROJECT_ROOT))
    return report


if __name__ == "__main__":
    res = run_all_benchmarks(quick="--quick" in sys.argv)
    print(json.dumps(res, indent=2))
