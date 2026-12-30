# Changelog

All notable changes to the Communication Reliability Simulator (CRS) are recorded here.

## [1.0.0-rc1] — 2026-12-30 (`engineering-upgrade`)

### Added
- **Core Data Contracts & Validation (`core/models.py`, `core/validation.py`):** Immutable dataclasses (`AlgorithmConfig`, `EncodedFrame`, `TransmittedFrame`, `ChannelResult`, `ReceiverResult`, `EvaluationResult`, `TrialRecord`), explicit `ReceiverStatus`, `ComparisonRegime`, and `ChecksumStatus` enums, strict ASCII vs explicit UTF-8 conversion, and duplicate-rejecting bit-position validation.
- **Standardized Parameterized CRC (`algorithms/crc.py`):** Separate byte-oriented `CRC-8/SMBUS`, `CRC-16/IBM-3740 (CCITT-FALSE)`, and `CRC-32/ISO-HDLC` engines with bitwise register and 256-entry lookup table variants verified against `binascii.crc32` and Rocksoft check/residue vectors.
- **Extended Hamming (8,4) SECDED (`algorithms/secded.py`):** Full SECDED decision table with single-error correction and guaranteed double-error uncorrectable rejection.
- **Stochastic & Erasure Channels (`simulation/binary_symmetric.py`, `simulation/gilbert_elliott.py`, `core/channel.py`):** Binary Symmetric Channel (BSC) with exact Binomial helpers, two-state Markov Gilbert–Elliott channel with stationary vs observed occupancy tracking, Frame Erasure channel, and XOR effective-mask overlapping multi-burst support.
- **Strict Receiver Isolation & Independent Evaluation (`core/evaluation.py`, `core/networking.py`):** `IsolatedReceiver`, `CommunicationPipeline`, and `FairComparisonEngine` supporting Regimes A, B, C, and D with order-independent SHA-256 derived seeds.
- **Discrete-Event Engine & Stop-and-Wait ARQ (`simulation/event_engine.py`, `protocols/framing.py`, `protocols/stop_and_wait.py`, `protocols/protocol_metrics.py`):** Virtual-clock `heapq` DES engine, 24-bit educational framing with bounded parsing, alternating-bit Stop-and-Wait ARQ, and Strategies A/B/C/D comparison.
- **Reproducible Experimental Framework (`experiments/statistics.py`, `experiments/experiment_runner.py`, `experiments/historical_audit.py`, `experiments/configurations/*.json`):** JSON-driven configs, Wilson CIs, exact 1-sided 95% zero-failure upper bounds, provenance metadata export, scientific charts, and historical prototype audit.
- **Streaming Packet Analysis (`traffic/capture_reader.py`, `traffic/packet_parser.py`, `traffic/checksum_audit.py`):** Bounded `PcapReader` streaming, magic-byte validation, path-traversal protection, capture cleanup, and independent RFC 1071 checksum audits for IPv4, TCP (v4/v6), UDP (v4/v6), ICMPv4, and ICMPv6.
- **Cryptographic Integrity Laboratory (`integrity/integrity_comparison.py`):** 6-scenario educational comparison of Parity, RFC 1071 Checksum, CRC-32, SHA-256, and HMAC-SHA-256 (`hmac.compare_digest`).
- **Computational Benchmarks (`benchmarks/run_benchmarks.py`):** `perf_counter_ns` + `tracemalloc` benchmark suite comparing equivalent CRC variants, all 8 algorithms, experiment throughput, and PCAP throughput.
- **Complete CLI & 7-Lab Flask Workbench (`main.py`, `run_web.py`, `web/*`):** 11 CLI subcommands with `--json`, localhost-only Flask workbench with XSS-escaped rendering and 10 MB upload bounds.
- **Layered Automated Test Suite (`tests/unit`, `tests/exhaustive`, `tests/integration`, `tests/regression`):** 47 automated tests including exhaustive 2,048 Hamming (7,4) and 4,096 SECDED (8,4) verification.
- **Technical Documentation (`docs/*.md`, `README.md`, `CONTRIBUTORS.md`, `pyproject.toml`).**

### Fixed
- Corrected false claim in prototype `algorithms/checksum.py` docstring stating 1's-complement checksum detects all odd-bit errors (3-bit carry cancellation counterexample documented and tested).
- Fixed receiver-isolation leak where prototype `HammingCode.verify()` compared against stored `self._last_payload`.
- Fixed prototype `core/traffic_analysis.py` TCP checksum check that compared a packet's checksum to itself instead of recomputing over the pseudo-header.
- Fixed prototype `core/history.py` fabricating 8 synthetic baseline entries (`EXP-0001..0008`); moved runtime history to gitignored `runtime/`.
- Fixed prototype `run_web.py` binding to `0.0.0.0`; restricted default binding to `127.0.0.1`.
- Fixed prototype `algorithms/two_dim_parity.py` docstring/code padding mismatch and added detection-only vs correction mode separation.

## [0.1.0-original-prototype] — Preserved Semester 3 Baseline (`commit f68aae1`)
- Preserved original DCN Semester 3 course project intact as local Git tag `v0.1.0-original-prototype`.
