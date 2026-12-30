# CRS Experiment Summary: crs_standard_educational

- **Description:** Standard reproducible educational experiment covering RQ1 (error weight), RQ2 (CRC bursts), RQ3 (payload length), RQ4 (redundancy vs reliability), RQ5 (BSC vs Gilbert-Elliott), RQ7 (Hamming miscorrection), RQ8 (SECDED), and RQ10 (theory vs measurement).
- **Comparison Regime:** `regime_b_complete_codeword`
- **Master Seed:** `202612` (SHA-256 deterministic per-trial derivation)
- **Total Trials:** 32,000 (wall time: 3.225s)
- **Git Commit:** `1f21b817821fedba83b81934f5d5885299ffd515`
- **Python:** `3.13.14`

| Algorithm | Channel | Payload (bits) | Trials | Corrupted | Det Rate | 95% Wilson CI | Corrected | Miscorrected | Undetected |
|---|---|---:|---:|---:|---:|---|---:|---:|---:|
| vrc | clean ({}) | 32 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| lrc | clean ({}) | 32 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| two_dim_parity | clean ({}) | 32 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| internet_checksum | clean ({}) | 32 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| crc_edu | clean ({}) | 32 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| crc_std | clean ({}) | 32 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| hamming74 | clean ({}) | 32 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| secded | clean ({}) | 32 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| vrc | fixed_count ({'count': 1}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| lrc | fixed_count ({'count': 1}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | fixed_count ({'count': 1}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | fixed_count ({'count': 1}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | fixed_count ({'count': 1}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | fixed_count ({'count': 1}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | fixed_count ({'count': 1}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 200 | 0 | 0 |
| secded | fixed_count ({'count': 1}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 200 | 0 | 0 |
| vrc | fixed_count ({'count': 2}) | 32 | 200 | 200 | 0.00% | [0.0%, 1.9%] | 0 | 0 | 200 |
| lrc | fixed_count ({'count': 2}) | 32 | 200 | 200 | 90.50% | [85.6%, 93.8%] | 0 | 0 | 19 |
| two_dim_parity | fixed_count ({'count': 2}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | fixed_count ({'count': 2}) | 32 | 200 | 200 | 98.50% | [95.7%, 99.5%] | 0 | 0 | 3 |
| crc_edu | fixed_count ({'count': 2}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | fixed_count ({'count': 2}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | fixed_count ({'count': 2}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 179 | 21 | 0 |
| secded | fixed_count ({'count': 2}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 175 | 0 | 0 |
| vrc | fixed_count ({'count': 3}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| lrc | fixed_count ({'count': 3}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | fixed_count ({'count': 3}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | fixed_count ({'count': 3}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | fixed_count ({'count': 3}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | fixed_count ({'count': 3}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | fixed_count ({'count': 3}) | 32 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 132 | 67 | 1 |
| secded | fixed_count ({'count': 3}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 142 | 2 | 0 |
| vrc | fixed_count ({'count': 4}) | 32 | 200 | 200 | 0.00% | [0.0%, 1.9%] | 0 | 0 | 200 |
| lrc | fixed_count ({'count': 4}) | 32 | 200 | 200 | 96.50% | [93.0%, 98.3%] | 0 | 0 | 7 |
| two_dim_parity | fixed_count ({'count': 4}) | 32 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 0 | 0 | 1 |
| internet_checksum | fixed_count ({'count': 4}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | fixed_count ({'count': 4}) | 32 | 200 | 200 | 98.50% | [95.7%, 99.5%] | 0 | 0 | 3 |
| crc_std | fixed_count ({'count': 4}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | fixed_count ({'count': 4}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 97 | 103 | 0 |
| secded | fixed_count ({'count': 4}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 81 | 6 | 0 |
| vrc | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 32 | 200 | 200 | 48.50% | [41.7%, 55.4%] | 0 | 0 | 103 |
| lrc | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 32 | 200 | 200 | 88.00% | [82.8%, 91.8%] | 14 | 162 | 24 |
| secded | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 32 | 200 | 200 | 92.50% | [88.0%, 95.4%] | 19 | 64 | 15 |
| vrc | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 32 | 200 | 200 | 45.00% | [38.3%, 51.9%] | 0 | 0 | 110 |
| lrc | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 200 | 0 |
| secded | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 32 | 200 | 200 | 99.00% | [96.4%, 99.7%] | 3 | 82 | 2 |
| vrc | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 32 | 200 | 200 | 55.00% | [48.1%, 61.7%] | 0 | 0 | 90 |
| lrc | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 32 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 0 | 0 | 1 |
| internet_checksum | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 32 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 0 | 0 | 1 |
| crc_std | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 200 | 0 |
| secded | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 32 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 49 | 0 |
| vrc | bsc ({'p': 0.01}) | 32 | 200 | 52 | 88.46% | [77.0%, 94.6%] | 0 | 0 | 6 |
| lrc | bsc ({'p': 0.01}) | 32 | 200 | 66 | 100.00% | [94.5%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | bsc ({'p': 0.01}) | 32 | 200 | 72 | 100.00% | [94.9%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | bsc ({'p': 0.01}) | 32 | 200 | 69 | 98.55% | [92.2%, 99.7%] | 0 | 0 | 1 |
| crc_edu | bsc ({'p': 0.01}) | 32 | 200 | 65 | 100.00% | [94.4%, 100.0%] | 0 | 0 | 0 |
| crc_std | bsc ({'p': 0.01}) | 32 | 200 | 90 | 100.00% | [95.9%, 100.0%] | 0 | 0 | 0 |
| hamming74 | bsc ({'p': 0.01}) | 32 | 200 | 89 | 100.00% | [95.9%, 100.0%] | 85 | 4 | 0 |
| secded | bsc ({'p': 0.01}) | 32 | 200 | 108 | 100.00% | [96.6%, 100.0%] | 105 | 0 | 0 |
| vrc | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 32 | 200 | 99 | 61.62% | N/A | 0 | 0 | 38 |
| lrc | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 32 | 200 | 125 | 98.40% | N/A | 0 | 0 | 2 |
| two_dim_parity | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 32 | 200 | 128 | 100.00% | N/A | 0 | 0 | 0 |
| internet_checksum | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 32 | 200 | 130 | 98.46% | N/A | 0 | 0 | 2 |
| crc_edu | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 32 | 200 | 127 | 100.00% | N/A | 0 | 0 | 0 |
| crc_std | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 32 | 200 | 137 | 100.00% | N/A | 0 | 0 | 0 |
| hamming74 | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 32 | 200 | 143 | 99.30% | N/A | 93 | 49 | 1 |
| secded | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 32 | 200 | 150 | 100.00% | N/A | 93 | 8 | 0 |
| vrc | clean ({}) | 128 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| lrc | clean ({}) | 128 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| two_dim_parity | clean ({}) | 128 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| internet_checksum | clean ({}) | 128 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| crc_edu | clean ({}) | 128 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| crc_std | clean ({}) | 128 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| hamming74 | clean ({}) | 128 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| secded | clean ({}) | 128 | 200 | 0 | N/A | N/A | 0 | 0 | 0 |
| vrc | fixed_count ({'count': 1}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| lrc | fixed_count ({'count': 1}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | fixed_count ({'count': 1}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | fixed_count ({'count': 1}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | fixed_count ({'count': 1}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | fixed_count ({'count': 1}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | fixed_count ({'count': 1}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 200 | 0 | 0 |
| secded | fixed_count ({'count': 1}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 200 | 0 | 0 |
| vrc | fixed_count ({'count': 2}) | 128 | 200 | 200 | 0.00% | [0.0%, 1.9%] | 0 | 0 | 200 |
| lrc | fixed_count ({'count': 2}) | 128 | 200 | 200 | 86.00% | [80.5%, 90.1%] | 0 | 0 | 28 |
| two_dim_parity | fixed_count ({'count': 2}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | fixed_count ({'count': 2}) | 128 | 200 | 200 | 97.00% | [93.6%, 98.6%] | 0 | 0 | 6 |
| crc_edu | fixed_count ({'count': 2}) | 128 | 200 | 200 | 99.00% | [96.4%, 99.7%] | 0 | 0 | 2 |
| crc_std | fixed_count ({'count': 2}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | fixed_count ({'count': 2}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 192 | 8 | 0 |
| secded | fixed_count ({'count': 2}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 197 | 0 | 0 |
| vrc | fixed_count ({'count': 3}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| lrc | fixed_count ({'count': 3}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | fixed_count ({'count': 3}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | fixed_count ({'count': 3}) | 128 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 0 | 0 | 1 |
| crc_edu | fixed_count ({'count': 3}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | fixed_count ({'count': 3}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | fixed_count ({'count': 3}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 180 | 20 | 0 |
| secded | fixed_count ({'count': 3}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 182 | 0 | 0 |
| vrc | fixed_count ({'count': 4}) | 128 | 200 | 200 | 0.00% | [0.0%, 1.9%] | 0 | 0 | 200 |
| lrc | fixed_count ({'count': 4}) | 128 | 200 | 200 | 94.50% | [90.4%, 96.9%] | 0 | 0 | 11 |
| two_dim_parity | fixed_count ({'count': 4}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | fixed_count ({'count': 4}) | 128 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 0 | 0 | 1 |
| crc_edu | fixed_count ({'count': 4}) | 128 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 0 | 0 | 1 |
| crc_std | fixed_count ({'count': 4}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | fixed_count ({'count': 4}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 171 | 29 | 0 |
| secded | fixed_count ({'count': 4}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 159 | 1 | 0 |
| vrc | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 128 | 200 | 200 | 51.00% | [44.1%, 57.8%] | 0 | 0 | 98 |
| lrc | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 128 | 200 | 200 | 87.00% | [81.6%, 91.0%] | 18 | 156 | 26 |
| secded | stochastic_burst ({'burst_length': 4, 'interior_prob': 0.5}) | 128 | 200 | 200 | 94.00% | [89.8%, 96.5%] | 16 | 73 | 12 |
| vrc | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 128 | 200 | 200 | 54.00% | [47.1%, 60.8%] | 0 | 0 | 92 |
| lrc | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| two_dim_parity | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 128 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 3 | 196 | 1 |
| secded | stochastic_burst ({'burst_length': 8, 'interior_prob': 0.5}) | 128 | 200 | 200 | 99.50% | [97.2%, 99.9%] | 3 | 76 | 1 |
| vrc | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 128 | 200 | 200 | 48.00% | [41.2%, 54.9%] | 0 | 0 | 104 |
| lrc | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 128 | 200 | 200 | 99.00% | [96.4%, 99.7%] | 0 | 0 | 2 |
| two_dim_parity | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_edu | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| crc_std | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 0 | 0 |
| hamming74 | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 200 | 0 |
| secded | stochastic_burst ({'burst_length': 16, 'interior_prob': 0.5}) | 128 | 200 | 200 | 100.00% | [98.1%, 100.0%] | 0 | 45 | 0 |
| vrc | bsc ({'p': 0.01}) | 128 | 200 | 150 | 58.67% | [50.7%, 66.2%] | 0 | 0 | 62 |
| lrc | bsc ({'p': 0.01}) | 128 | 200 | 151 | 95.36% | [90.7%, 97.7%] | 0 | 0 | 7 |
| two_dim_parity | bsc ({'p': 0.01}) | 128 | 200 | 163 | 100.00% | [97.7%, 100.0%] | 0 | 0 | 0 |
| internet_checksum | bsc ({'p': 0.01}) | 128 | 200 | 160 | 98.12% | [94.6%, 99.4%] | 0 | 0 | 3 |
| crc_edu | bsc ({'p': 0.01}) | 128 | 200 | 158 | 100.00% | [97.6%, 100.0%] | 0 | 0 | 0 |
| crc_std | bsc ({'p': 0.01}) | 128 | 200 | 156 | 100.00% | [97.6%, 100.0%] | 0 | 0 | 0 |
| hamming74 | bsc ({'p': 0.01}) | 128 | 200 | 176 | 100.00% | [97.9%, 100.0%] | 165 | 11 | 0 |
| secded | bsc ({'p': 0.01}) | 128 | 200 | 187 | 100.00% | [98.0%, 100.0%] | 167 | 1 | 0 |
| vrc | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 128 | 200 | 191 | 46.60% | N/A | 0 | 0 | 102 |
| lrc | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 128 | 200 | 183 | 98.91% | N/A | 0 | 0 | 2 |
| two_dim_parity | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 128 | 200 | 196 | 100.00% | N/A | 0 | 0 | 0 |
| internet_checksum | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 128 | 200 | 196 | 99.49% | N/A | 0 | 0 | 1 |
| crc_edu | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 128 | 200 | 193 | 99.48% | N/A | 0 | 0 | 1 |
| crc_std | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 128 | 200 | 183 | 100.00% | N/A | 0 | 0 | 0 |
| hamming74 | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 128 | 200 | 198 | 99.49% | N/A | 60 | 137 | 1 |
| secded | gilbert_elliott ({'alpha': 0.05, 'beta': 0.3, 'initial_state': 'G', 'p_bad': 0.2, 'p_good': 0.001, 'persist_state': True, 'transition_before_emit': True}) | 128 | 200 | 200 | 100.00% | N/A | 46 | 16 | 0 |
