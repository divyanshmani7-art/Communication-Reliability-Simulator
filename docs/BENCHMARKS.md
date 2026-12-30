# Computational Benchmarks

## 1. Measurement Methodology (`benchmarks/run_benchmarks.py`)

- **Timer:** `time.perf_counter_ns()` with payload setup excluded from timed loops.
- **Warm-up & Repeats:** 5 warm-up calls followed by 20 repeated measurements reporting median, mean, std, min, and max; peak memory tracked via `tracemalloc`.
- **Equivalence Discipline:** Optimization speedups are reported **only** across implementations verified to compute identical outputs on the exact same input bytes.
- **Disclaimer:** These figures measure local CPython software execution and do **not** represent physical hardware or wire-speed network throughput.

## 2. Measured Environment

- **Date (UTC):** `2026-12-30T17:18:16Z`
- **Python:** `3.13.14`
- **Platform:** `Windows-11-10.0.26300-SP0` (`AMD64 Family 25 Model 124 Stepping 0, AuthenticAMD`)
- **Raw Output:** `benchmarks/results/latest_benchmark.json`

## 3. Actual Results

### 3.1 Equivalent CRC Implementations (RQ9)

| CRC Family | Payload | Educational Bit-String | Byte Bitwise | 256-Entry Table | C `binascii.crc32` | Table vs Bitwise | C vs Table |
|---|---:|---:|---:|---:|---:|---:|---:|
| `CRC-32/ISO-HDLC` | 64 B | — | 42.18 µs | 10.30 µs | 0.12 µs | **4.09×** | **85.1×** |
| `CRC-32/ISO-HDLC` | 512 B | — | 285.00 µs | 57.76 µs | 0.24 µs | **4.93×** | **236.7×** |
| `CRC-32/ISO-HDLC` | 4,096 B | — | 2,296.93 µs | 462.04 µs | 1.33 µs | **4.97×** | **346.9×** |
| `CRC-8/SMBUS` (zero-init poly) | 64 B | 182.75 µs | 34.53 µs | 8.13 µs | — | 4.25× (22.5× vs edu) | — |
| `CRC-8/SMBUS` (zero-init poly) | 512 B | 1,524.35 µs | 257.00 µs | 42.63 µs | — | 6.03× (35.8× vs edu) | — |

### 3.2 Algorithm Encode / Decode Latency (64-bit Payload, Median µs)

| Algorithm | Encoded Bits | Encode Median (µs) | Decode Median (µs) | Encode Peak Alloc (B) |
|---|---:|---:|---:|---:|
| `vrc` | 65 | 6.54 | 8.88 | 1,090 |
| `lrc` | 72 | 12.56 | 10.20 | 1,919 |
| `two_dim_parity` | 81 | 23.19 | 14.40 | 2,877 |
| `internet_checksum` | 80 | 20.79 | 11.21 | 3,777 |
| `crc_edu` (CRC-8) | 72 | 31.78 | 32.37 | 1,525 |
| `crc_std` (CRC-32 table) | 96 | 12.53 | 21.33 | 1,409 |
| `hamming74` | 112 | 23.36 | 44.10 | 2,454 |
| `secded` | 128 | 26.78 | 44.57 | 2,469 |

### 3.3 End-to-End Workflow Throughput

- **Experiment Runner (`smoke_test.json`, 800 trials):** `4,819.8 trials/s`
- **Streaming PCAP Parse + Independent RFC 1071 Audit (9-packet fixture):** `3,723.1 packets/s`

## 4. Reproduction Command

```powershell
.\.venv\Scripts\python.exe main.py benchmark
```
