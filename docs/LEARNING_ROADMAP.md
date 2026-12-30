# Independent Learning & Reimplementation Roadmap

> **Transparency Statement:** Under the *Full Implementation Authorization — CRS v1.0.0*, all 11 previously learner-reserved modules were implemented with AI engineering assistance so the complete CRS v1.0.0 framework could be built, integrated, and verified end-to-end. To develop genuine engineering mastery and defend every mathematical foundation independently, Divyansh Mani should reimplement each module below from scratch on a personal practice branch and verify against the existing independent test suite.

## Learner-Owned Module Reimplementation Checklist

| # | Module / Function | File | Prerequisite Concepts | Verification Test |
|---|---|---|---|---|
| 1 | Binary & input validation | `core/validation.py` | Encoding boundaries (ASCII vs UTF-8), leading-zero preservation, bounds checking | `tests/unit/test_validation_and_contracts.py` |
| 2 | VRC encoding & verification | `algorithms/parity.py` | XOR over GF(2), Hamming weight, $d_{\min} = 2$ | `test_vrc_spec_reference_vectors`, `test_exhaustive_vrc_512_combinations` |
| 3 | LRC encoding & verification | `algorithms/lrc.py` | Block framing, padding metadata, column-cancellation blind spots | `test_lrc_spec_reference_vector_and_same_column_cancellation` |
| 4 | 2D rectangular parity | `algorithms/two_dim_parity.py` | Product codes, corner parity, $d_{\min} = 4$, 4-bit rectangle counterexamples, 3-bit miscorrection | `test_exhaustive_2d_parity_weights_1_2_3_and_weight4_rectangles` |
| 5 | Controlled bit corruption | `simulation/error_generator.py` | Sampling without replacement, XOR effective masks for overlapping bursts | `test_manual_fixed_count_multiburst_and_erasure` |
| 6 | Educational CRC GF(2) division | `algorithms/crc.py` (`modulo2_divide`) | Polynomial rings over GF(2), $(x+1)$ factor, burst bound $L \le r$ | `test_educational_crc_spec_reference_vector`, `test_exhaustive_crc_single_bursts_and_odd_weights` |
| 7 | Internet Checksum (RFC 1071) | `algorithms/checksum.py` | Big-endian 16-bit words, one's-complement end-around carry, $+0/-0$, carry cancellation | `test_internet_checksum_spec_vectors_and_edge_cases` |
| 8 | Hamming (7,4) encode & syndrome decode | `algorithms/hamming.py` | Linear block codes, parity-check matrix $H$, syndrome lookup, double-error miscorrection | `test_exhaustive_hamming74_all_2048_combinations` |
| 9 | Extended Hamming (8,4) SECDED decision logic | `algorithms/secded.py` | Overall parity extension, $d_{\min}=4$, 4-row SECDED decision table | `test_exhaustive_secded84_all_4096_combinations` |
| 10 | Binary Symmetric Channel sampling | `simulation/binary_symmetric.py` | Independent Bernoulli trials, Binomial distribution, isolated `random.Random` | `test_bsc_boundaries_and_determinism` |
| 11 | Stop-and-Wait ARQ state transitions | `protocols/stop_and_wait.py` | Alternating-bit sequence numbers, timer cancellation, duplicate suppression | `test_arq_all_12_mandatory_scenarios` |

## Recommended Practice Workflow

1. Create a personal practice branch: `git checkout -b learner-reimplementation`.
2. Pick one module at a time, replace its core function body with `raise NotImplementedError`, and reimplement it from mathematical first principles without copying the reference code.
3. Run the matching `unittest` target until all reference-vector and exhaustive tests pass without modifying any test assertions.
4. Record your hand-worked derivations and passing test transcripts as independent competency evidence.
