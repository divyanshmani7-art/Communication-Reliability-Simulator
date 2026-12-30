# Testing Strategy & Verification Evidence

## 1. Layered Test Architecture

CRS uses standard-library `unittest` organized into six verification levels (`tests/`):

| Directory / File | Verification Level | Coverage Highlights |
|---|---|---|
| `tests/unit/test_validation_and_contracts.py` | Level 2 (Unit) | Binary leading zeros, strict ASCII vs UTF-8, byte/bit padding, probability bounds, duplicate bit-position rejection, CRC generator validation |
| `tests/unit/test_algorithms_reference_vectors.py` | Level 1 & 2 (Ref Vectors) | Hand-worked & published standards: VRC (`1011001`), LRC (`11011110`), 2D Parity (4-bit rectangle & 3-bit miscorrection), RFC 1071 (`0x9753`, `0xFFFE`, multi-carry, odd-byte, 3-bit carry cancellation), Educational CRC (`1101011011`/`10011` $\to$ `1110`), Standardized CRC (`0xF4`, `0x29B1`, `0xCBF43926`, `0xDEBB20E3`, `binascii.crc32`), Hamming (`0110011`), SECDED (`01100110` all 4 table rows) |
| `tests/exhaustive/test_exhaustive_codes.py` | Level 3 (Exhaustive) | VRC (512 masks), 2D Parity (all weight 1–3 + exact 18 weight-4 rectangles), CRC single/burst/odd, **all 2,048 Hamming (7,4) combinations**, **all 4,096 SECDED (8,4) combinations** |
| `tests/integration/test_channels_and_pipeline.py` | Level 4 & 5 (Integration) | Receiver isolation `TypeError` enforcement, BSC exact $p=0/1$, Gilbert–Elliott degenerate & ergodic occupancy, overlapping multi-burst XOR mask, Frame Erasure, Fair Comparison Regimes A–D order-independence |
| `tests/integration/test_protocols_and_experiments.py` | Level 5 (Integration) | Bounded frame header parsing, **all 12 mandatory Stop-and-Wait ARQ scenarios**, Strategies A–D, Wilson CI zero-denominator `None`, exact $1 - 0.05^{1/N}$, deterministic experiment reproducibility, historical audit |
| `tests/integration/test_traffic_and_integrity.py` | Level 5 (Integration) | 9-packet synthetic PCAP fixture (IPv4/TCP/UDP/ICMPv4/IPv6/ICMPv6/invalid), fragmented & truncated `INCONCLUSIVE`, malformed magic bytes, file-size bound, cleanup, captured-payload immutability, all 6 Integrity Lab scenarios |
| `tests/regression/test_cli_and_web.py` | Level 6 (Application) | All CLI subcommands (`--json`, clean exit code 2 on invalid input) + Flask `test_client()` tests for all 7 laboratories and upload/input validation |
| `tests/test_additions.py`, `tests/test_traffic.py` | Preserved Legacy Regression | All 13 original prototype automated tests retained and passing |

## 2. Test Independence Principle

Expected outputs in reference-vector tests are never computed using the production functions under test; they come from hand derivations (Specification Sections 14–21), Rocksoft/RevEng CRC catalogue vectors, RFC 1071 arithmetic, Python's C `binascii.crc32`, and exhaustive enumeration of codewords.

## 3. Verification Command & Actual Result

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -t . -v
```

- **Executed Result:** `Ran 47 tests in 10.542s — OK` (47 passed, 0 failed, 0 skipped).
- **Known Gaps:** No browser-automation (Playwright/Selenium) DOM click tests were run against the Flask frontend; frontend verification covers all backend Flask routes and static template delivery via `app.test_client()`.
