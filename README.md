# Communication Reliability Simulator (CRS)

**Version:** 1.0.0-rc1  
**Domain:** Bit-Level & Protocol-Level Communication Reliability Simulation  
**Stack:** Python 3.12+ (verified on Python 3.13.14 Windows), Flask, NumPy, Pandas, Matplotlib, Scapy

An experimental software framework for studying error-control codes, stochastic communication channels, reliable transmission protocols, packet-level checksum validation, and the security boundary between accidental-error detection and cryptographic authentication.

> **Scope Boundary:** CRS is a bit-level and protocol-level software simulator. It is **not** a physical RF/electromagnetic channel simulator, a production network monitor, a Wireshark replacement, a production TCP stack, an intrusion detection system, a cryptographic library, or novel coding-theory research.

---

## Core Capabilities

| Subsystem | Implemented Components |
|---|---|
| **Error Detection** | VRC (even/odd parity), LRC (column parity), 2D Rectangular Parity (detection & 1-bit correction modes), 16-bit RFC 1071 Internet Checksum, Educational GF(2) CRC |
| **Standardized CRC** | Parameterized byte-oriented engine: `CRC-8/SMBUS`, `CRC-16/IBM-3740 (CCITT-FALSE)`, `CRC-32/ISO-HDLC` — both bitwise shift-register and 256-entry lookup table, verified against `binascii.crc32` |
| **Forward Error Correction** | Hamming (7,4) (`d_min=3`) and Extended Hamming (8,4) SECDED (`d_min=4`), exhaustively verified across all 2,048 and 4,096 payload/error-mask combinations |
| **Communication Channels** | Clean, Manual (duplicate-rejecting), Single-bit, Fixed-count, Dense Burst, Stochastic Burst, Multiple Bursts (XOR effective mask), Binary Symmetric Channel (BSC), Gilbert–Elliott 2-State Markov, Frame Erasure |
| **Receiver / Evaluator Separation** | Strictly isolated `IsolatedReceiver` accepting only `TransmittedFrame`; independent `GroundTruthEvaluator` classifying detection, correction, miscorrection, undetected corruption, and false alarms |
| **Fair Comparison Regimes** | Regime A (Payload-Targeted), Regime B (Complete-Codeword), Regime C (Fixed-Weight), Regime D (Equal-Resource bit budget) — order-independent |
| **Reliable Protocols** | Deterministic discrete-event engine (`heapq`, zero `time.sleep`), Educational Frame Format (24-bit header), Alternating-Bit Stop-and-Wait ARQ, Strategies A/B/C/D comparison |
| **Experiments & Statistics** | JSON-configured runs with SHA-256 deterministic per-trial seeds, Wilson score CIs, exact 1-sided 95% zero-failure upper bounds, replicate summaries, reproducible Matplotlib plots, and historical prototype audit |
| **Offline Packet Analysis** | Bounded streaming PCAP/PCAPNG reader (`PcapReader`), independent RFC 1071 IPv4/TCP/UDP/ICMPv4/ICMPv6 checksum audits, privacy/upload bounds, and read-only copied-payload simulation |
| **Cryptographic Integrity Lab** | 6-scenario contrast of Parity, Internet Checksum, CRC-32, SHA-256 (`hashlib`), and HMAC-SHA-256 (`hmac.compare_digest`) using ephemeral keys |

---

## Installation (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Pinned dependencies are documented in `requirements.txt` and `pyproject.toml`. Note that `scapy` is licensed under GPL-2.0-only; review license compatibility and collaborator ownership before public redistribution.

---

## Quick Start

### 1. Command-Line Interface (No Flask Required)

```powershell
# List all 8 algorithms
python main.py algorithms

# Encode with Educational CRC reference vector (1101011011 / 10011 -> 11010110111110)
python main.py encode -a crc_edu -p 1101011011 --param generator=10011 --trace

# Simulate SECDED double-bit rejection
python main.py simulate -a secded -p 1011 -c manual --ch-param positions=0,2

# Fair comparison under Regime B (complete codeword)
python main.py compare -p 1011011011001100 -r b -c fixed_count --ch-param count=2

# Compare Reliability Strategies A, B, C, D over BSC (p=0.005)
python main.py protocol --compare-strategies --frames 10 --forward-channel bsc --fwd-param p=0.005

# Run reproducible smoke experiment with plots
python main.py experiment --config experiments/configurations/smoke_test.json --plots

# Audit preserved historical prototype CSVs
python main.py experiment --audit-historical

# Inspect synthetic offline PCAP with independent RFC 1071 checksum audits
python main.py pcap -f samples/sample_capture.pcap

# Run the 6-scenario Cryptographic Integrity Laboratory
python main.py integrity

# Execute computational benchmarks
python main.py benchmark --quick
```

### 2. Local Flask Engineering Workbench

```powershell
python run_web.py
```

Opens at `http://127.0.0.1:5000` (localhost-only, `debug=False`). Provides all 7 interactive laboratories: Transmission, Coding Theory, Channel, Reliable ARQ, Experiment, Packet Analysis, and Integrity.

---

## Testing & Verification

```powershell
python -m unittest discover -s tests -t . -v
```

Verified result: **47 tests passed, 0 failed, 0 skipped** (including 512 exhaustive VRC cases, 2,048 exhaustive Hamming (7,4) cases, 4,096 exhaustive SECDED (8,4) cases, all 12 Stop-and-Wait ARQ scenarios, synthetic PCAP fixtures, CLI subcommands, and Flask routes).

---

## Technical Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Algorithms & Mathematical Foundations](docs/ALGORITHMS.md)
- [Channel Models](docs/CHANNEL_MODELS.md)
- [Framing & Stop-and-Wait ARQ Protocols](docs/PROTOCOLS.md)
- [Experimental Methodology & Historical Audit](docs/EXPERIMENTAL_METHODOLOGY.md)
- [Offline Packet Analysis](docs/PACKET_ANALYSIS.md)
- [Security & Cryptographic Integrity](docs/SECURITY_AND_INTEGRITY.md)
- [Testing & Reference Vectors](docs/TESTING.md)
- [Computational Benchmarks](docs/BENCHMARKS.md)
- [Independent Learning Roadmap](docs/LEARNING_ROADMAP.md)
- [Limitations](docs/LIMITATIONS.md)
- [Prototype Migration Record](docs/MIGRATION.md)
- [Changelog](CHANGELOG.md) | [Contributors](CONTRIBUTORS.md)

---

## Attribution & Development Disclosure

- **Original Semester 3 DCN Prototype Contributors:** Divyansh Mani, Arjun Gorey, Purva Deshmukh, Abhisht Goutam (Academic Guide: Prof. Yogesh Pawar). Preserved at local Git tag `v0.1.0-original-prototype`.
- **v1.0.0 Engineering Upgrade (`engineering-upgrade` branch):** Implemented with substantial AI engineering assistance under the Master Engineering Specification authorized by Divyansh Mani. Modules earmarked for future independent learner reimplementation are catalogued in [docs/LEARNING_ROADMAP.md](docs/LEARNING_ROADMAP.md).
- **Licensing:** No open-source license has been automatically applied pending agreement among all original contributors and review of third-party dependency licenses.
