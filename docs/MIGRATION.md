# Prototype Migration Record (`v0.1.0-original-prototype` $\to$ `v1.0.0-rc1`)

The original Semester 3 prototype (`commit f68aae1`) is preserved intact under local Git tag `v0.1.0-original-prototype` on branch `main`. All v1.0.0 engineering upgrades were performed incrementally on branch `engineering-upgrade`.

## Module Migration Table

| Module / Path | Status | Architectural Reason for Change |
|---|---|---|
| `core/models.py`, `core/validation.py` | **Newly Introduced** | Establish immutable typed contracts (`EncodedFrame`, `TransmittedFrame`, `ChannelResult`, `ReceiverResult`, `EvaluationResult`, `TrialRecord`) and strict binary/ASCII/UTF-8 validation. |
| `core/evaluation.py` | **Newly Introduced** | Isolate ground-truth classification exclusively outside the receiver. |
| `algorithms/base.py`, `algorithms/__init__.py` | **Newly Introduced** | Pure-stdlib unified `ErrorControlAlgorithm` interface and catalog registry. |
| `algorithms/parity.py`, `lrc.py`, `two_dim_parity.py` | **Modified (Incremental)** | Preserved legacy function APIs; added typed CRS classes, strict validation, explicit padding preservation, and 2D detection vs correction mode separation. |
| `algorithms/checksum.py` | **Modified (Bug Fix + Expanded)** | Fixed false docstring claim about detecting all odd errors; added byte-oriented RFC 1071 16-bit big-endian engine with odd-byte calculation padding and $+0/-0$ handling. |
| `algorithms/crc.py` | **Modified (Expanded)** | Kept Educational GF(2) CRC separate; added parameterized Standardized CRC (`CRC-8/SMBUS`, `CRC-16/IBM-3740`, `CRC-32/ISO-HDLC`) with bitwise & 256-entry lookup table engines. |
| `algorithms/hamming.py` | **Modified (Receiver Isolation)** | Added receiver-isolated `Hamming74Algorithm` while preserving legacy functions for `tests/test_additions.py`. |
| `algorithms/secded.py` | **Newly Introduced** | Extended Hamming (8,4) SECDED with full 4-case decision table. |
| `simulation/error_generator.py`, `core/channel.py` | **Modified (Expanded)** | Added isolated `random.Random` support, strict duplicate/OOB rejection, overlapping multi-burst XOR effective masks, and Frame Erasure. |
| `simulation/binary_symmetric.py`, `gilbert_elliott.py` | **Newly Introduced** | Stochastic BSC and two-state Markov Gilbert–Elliott channel models with theoretical formulas. |
| `simulation/event_engine.py`, `protocols/*.py` | **Newly Introduced** | Deterministic virtual-clock DES (`heapq`), 24-bit educational framing, Stop-and-Wait ARQ, and Strategies A/B/C/D comparison. |
| `core/networking.py`, `core/detection.py`, `core/__init__.py` | **Modified (Refactored)** | Added `IsolatedReceiver`, `CommunicationPipeline`, `FairComparisonEngine` (Regimes A–D), lazy `__getattr__` exports to prevent circular imports, while retaining legacy `NetworkSimulator`. |
| `core/history.py` | **Modified (Bug Fix)** | Removed fabricated initial baseline simulations (`EXP-0001..EXP-0008`); moved local history to gitignored `runtime/`. |
| `experiments/*.py`, `experiments/configurations/*.json` | **Modified + Expanded** | Added JSON-driven reproducible experiments with SHA-256 seeds, `statistics.py` (Wilson CI, zero-failure upper bound), and `historical_audit.py`. Preserved historical prototype CSVs untouched. |
| `traffic/*.py`, `core/traffic_analysis.py` | **Refactored + Newly Introduced** | Replaced in-memory `rdpcap` with streaming `PcapReader`, added magic-byte validation, size/packet limits, cleanup, and fixed broken TCP/UDP/ICMP checksum verification using independent RFC 1071. |
| `integrity/integrity_comparison.py` | **Newly Introduced** | 6-scenario Cryptographic Integrity Laboratory (`hashlib`, `hmac.compare_digest`). |
| `benchmarks/run_benchmarks.py` | **Newly Introduced** | Dedicated `perf_counter_ns` + `tracemalloc` benchmark suite. |
| `main.py`, `run_web.py`, `web/*`, `web_integration/*` | **Modified (Integrated)** | Full 11-subcommand argparse CLI; localhost-bound 7-laboratory Flask workbench with XSS-safe rendering and bounded uploads. |
| `tests/test_additions.py`, `tests/test_traffic.py` | **Retained** | All 13 original regression tests kept intact and passing. |
| `tests/unit/`, `exhaustive/`, `integration/`, `regression/` | **Newly Introduced** | 34 new layered tests (47 total) including 2,048 Hamming and 4,096 SECDED exhaustive verification. |
| `experiment_results.csv`, `metrics_results.csv`, `visualization/*.png` | **Retained (Preserved Historical)** | Kept untouched in repo root for historical provenance; audited in `docs/EXPERIMENTAL_METHODOLOGY.md`. |
