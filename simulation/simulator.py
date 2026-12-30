"""Simulation Engine Facade for Communication Reliability Simulator (CRS).

Provides both:
- Typed CRS `run_crs_simulation(...)` and `compare_crs_algorithms(...)` backed by
  `CommunicationPipeline` and `FairComparisonEngine`.
- Backward-compatible `simulate(...)` and `compare_all_techniques(...)`.
"""

from __future__ import annotations

import random
from typing import Any, Dict, List, Optional, Sequence, Union

from algorithms import ErrorControlAlgorithm, create_algorithm
from core.channel import create_channel
from core.models import ComparisonRegime
from core.networking import (
    CommunicationPipeline,
    FairComparisonEngine,
    NetworkSimulator,
    PipelineExecutionResult,
)

_simulator_instance = NetworkSimulator()
_pipeline_instance = CommunicationPipeline()
_comparison_engine = FairComparisonEngine()


def run_crs_simulation(
    payload: str,
    algorithm_id: str = "crc_edu",
    algorithm_params: Optional[Dict[str, Any]] = None,
    channel_type: str = "single",
    channel_params: Optional[Dict[str, Any]] = None,
    seed: Optional[int] = None,
) -> PipelineExecutionResult:
    """Execute a receiver-isolated, ground-truth-evaluated CRS transmission."""
    alg = create_algorithm(algorithm_id, **(algorithm_params or {}))
    ch_params = dict(channel_params or {})
    if seed is not None and "seed" not in ch_params:
        ch_params["seed"] = seed
    channel = create_channel(channel_type, **ch_params)
    rng = random.Random(seed) if seed is not None else None
    return _pipeline_instance.run(payload, alg, channel, rng=rng)


def compare_crs_algorithms(
    payload: str,
    algorithm_specs: Optional[Sequence[Tuple[str, Dict[str, Any]]]] = None,
    *,
    regime: ComparisonRegime = ComparisonRegime.COMPLETE_CODEWORD,
    channel_type: str = "fixed_count",
    channel_params: Optional[Dict[str, Any]] = None,
    master_seed: int = 42,
    bit_budget: int = 1024,
) -> Dict[str, Any]:
    """Compare algorithms under an explicitly specified fair comparison regime."""
    if algorithm_specs is None:
        algs: List[ErrorControlAlgorithm] = [
            create_algorithm("vrc", mode="even"),
            create_algorithm("lrc", block_size=8),
            create_algorithm("two_dim_parity", col_size=8),
            create_algorithm("internet_checksum", word_size=16),
            create_algorithm("crc_edu", generator="100000111"),
            create_algorithm("crc_std", preset="CRC-32/ISO-HDLC"),
            create_algorithm("hamming74"),
            create_algorithm("secded"),
        ]
    else:
        algs = [create_algorithm(aid, **params) for aid, params in algorithm_specs]
    return _comparison_engine.compare(
        payload,
        algs,
        regime=regime,
        channel_type=channel_type,
        channel_params=channel_params,
        master_seed=master_seed,
        bit_budget=bit_budget,
    )


def simulate(
    data: str,
    technique: str = "CRC",
    error_type: str = "single",
    error_amount: Union[int, float, List[int], Dict[str, Any]] = 1,
    crc_generator: str = "100000111",
    checksum_word_size: int = 8,
    forced_indices: Optional[List[int]] = None,
    rng: Optional[random.Random] = None,
) -> Dict[str, Any]:
    """Backward-compatible single-transmission simulator."""
    return _simulator_instance.simulate(
        data=data,
        technique=technique,
        error_type=error_type,
        error_amount=error_amount,
        crc_generator=crc_generator,
        checksum_word_size=checksum_word_size,
        forced_indices=forced_indices,
        rng=rng,
    )


def compare_all_techniques(
    data: str,
    error_type: str = "multiple",
    error_amount: Union[int, float, List[int], Dict[str, Any]] = 2,
    seed: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Backward-compatible multi-technique comparison."""
    return _simulator_instance.compare_all(
        data=data,
        error_type=error_type,
        error_amount=error_amount,
        seed=seed,
    )
