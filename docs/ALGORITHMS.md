# Algorithms & Mathematical Foundations

## 1. Coding-Theory Foundations

Let a linear block code map $k$ payload bits into $n$-bit codewords over $\text{GF}(2)$ with minimum Hamming distance $d_{\min}$:

- **Code Rate:** $R = k / n$
- **Total Overhead Ratio:** $(n - k) / k$ (accounting for both padding and check bits)
- **Guaranteed Error Detection (detector-only mode):** up to $d_{\min} - 1$ errors.
- **Guaranteed Unique Error Correction:** up to $\lfloor (d_{\min} - 1) / 2 \rfloor$ errors.

> **Important Distinction:** When a decoder attempts correction on an error pattern outside its correction radius, it does **not** necessarily detect the error as uncorrectable — it may silently **miscorrect** into an unintended codeword.

---

## 2. Implemented Algorithms

### 2.1 Vertical Redundancy Check (VRC — `algorithms/parity.py`)
- **Rule:** Even parity satisfies $\bigoplus_{i} b_i = 0$; odd parity satisfies $\bigoplus_{i} b_i = 1$.
- **Parameters:** `mode` (`even` or `odd`). Empty payloads rejected.
- **Reference Vector:** Payload `1011001` (4 ones) $\to$ Even: `10110010`, Odd: `10110011`.
- **Guarantees:** $d_{\min} = 2$; detects 100% of odd-weight errors; misses 100% of nonzero even-weight errors; 0-bit correction.
- **Complexity:** $O(k)$ time, $O(k)$ space.

### 2.2 Longitudinal Redundancy Check (LRC — `algorithms/lrc.py`)
- **Rule:** Arranges payload into rows of width $W$ (default 8 bits, trailing-zero padded), XORs each column to form a $W$-bit Block Check Character (BCC).
- **Reference Vector:** Rows `10110010`, `01101100` $\to$ Even LRC `11011110`.
- **Guarantees & Limitations:** Detects all single-bit errors and bursts of length $\le W$. Column-only LRC has $d_{\min} = 2$: any two flips in the same column cancel out and go undetected.
- **Complexity:** $O(k)$ time for fixed $W$.

### 2.3 Two-Dimensional Rectangular Parity (`algorithms/two_dim_parity.py`)
- **Rule:** Product code adding row parity, column parity, and bottom-right corner parity over an $(R+1)\times(C+1)$ matrix.
- **Guarantees:** $d_{\min} = 4$.
  - **Detection-only mode:** detects 100% of nonzero error weights 1, 2, and 3.
  - **Correction mode:** corrects 100% of single-bit errors (at unique failing row/column intersection).
- **Failure Patterns:** 4-bit rectangular patterns at $(r_1,c_1), (r_1,c_2), (r_2,c_1), (r_2,c_2)$ are completely undetectable; certain 3-bit patterns produce a 1-row, 1-column syndrome and cause **miscorrection** in correction mode.
- **Complexity:** $O(k)$ time and space.

### 2.4 Internet Checksum (RFC 1071 — `algorithms/checksum.py`)
- **Rule:** Big-endian 16-bit words summed via one's-complement arithmetic with end-around carry folding, then bitwise complemented. Odd byte lengths receive a temporary trailing `0x00` calculation byte that is not transmitted.
- **Reference Vectors:**
  - `0x1234 + 0x5678 = 0x68AC` $\to$ checksum `0x9753`.
  - `0xFFFF + 0x0001` $\to$ folded sum `0x0001` $\to$ checksum `0xFFFE`.
  - All-zero data (`0x0000`) $\to$ checksum `0xFFFF` ($-0$); all-one data (`0xFFFF`) $\to$ checksum `0x0000` ($+0$).
- **Limitations:** Invariant under word reordering and all-zero word insertion; compensating carries can cancel even **or odd** numbers of flips (verified 3-bit counterexample: `0000 0000 0002` $\to$ `0001 0001 0000` preserves checksum `0xFFFD`).
- **Complexity:** $O(N)$ time in byte count, $O(1)$ extra space.

### 2.5 Educational CRC (`algorithms/crc.py` — `EducationalCRCAlgorithm`)
- **Rule:** Transparent GF(2) polynomial division on bit strings; appends $r = \deg(G)$ zero bits, divides by $G(x)$ (requiring leading bit `1` and constant bit `1`), appends remainder. Clean codeword divides with remainder `0...0`.
- **Reference Vector:** Payload `1101011011`, Generator `10011` ($\deg = 4$) $\to$ Remainder `1110`, Codeword `11010110111110`, Clean Verification Remainder `0000`.
- **Guarantees:** Detects 100% of single-bit errors, 100% of nonzero bursts of length $L \le r$, and 100% of odd-weight errors whenever $(x+1) \mid G(x)$ (even number of `1`s in $G$). Longer burst detection rates ($1 - 2^{-r}$) are model-dependent approximations, not universal guarantees.
- **Complexity:** $O(k \cdot r)$ naive bit-string division.

### 2.6 Standardized Parameterized CRC (`algorithms/crc.py` — `StandardCRCAlgorithm`)
Completely separated from educational division; supports Width, Poly, Init, RefIn, RefOut, XorOut, Check (ASCII `123456789`), and pre-XorOut Residue:

| Name | Width | Poly | Init | RefIn | RefOut | XorOut | Check (`123456789`) | Pre-XorOut Residue |
|---|---:|---|---|---|---|---|---|---|
| `CRC-8/SMBUS` | 8 | `0x07` | `0x00` | False | False | `0x00` | `0xF4` | `0x00` |
| `CRC-16/IBM-3740` | 16 | `0x1021` | `0xFFFF` | False | False | `0x0000` | `0x29B1` | `0x0000` |
| `CRC-32/ISO-HDLC` | 32 | `0x04C11DB7` | `0xFFFFFFFF` | True | True | `0xFFFFFFFF` | `0xCBF43926` | `0xDEBB20E3` |

- Implements equivalent bitwise shift-register (`crc_bitwise`) and 256-entry lookup table (`crc_table_driven`) engines, cross-verified against Python C `binascii.crc32`.
- **Important:** Standardized CRCs with nonzero `XorOut` (such as `CRC-32/ISO-HDLC`) do **not** produce an all-zero register after processing `data + fcs`; they converge to a fixed nonzero residue (`0xDEBB20E3` before XorOut).

### 2.7 Hamming (7,4) (`algorithms/hamming.py`)
- **1-Based Positions:** `1:P1, 2:P2, 3:D1, 4:P4, 5:D2, 6:D3, 7:D4`.
- **Equations:** $P_1 = D_1 \oplus D_2 \oplus D_4$, $P_2 = D_1 \oplus D_3 \oplus D_4$, $P_4 = D_2 \oplus D_3 \oplus D_4$.
- **Reference Vector:** `1011` $\to$ `0110011`. Syndrome $S = S_1 + 2S_2 + 4S_4$.
- **Exhaustive Proof (2,048 combinations):** 16/16 clean accepted, 112/112 single-bit corrected, 336/336 double-bit **miscorrected**, 112/560 weight-3 undetected codewords.

### 2.8 Extended Hamming (8,4) SECDED (`algorithms/secded.py`)
- Appends overall even parity $P_8$ at 1-based position 8 (`1011` $\to$ `01100110`), increasing $d_{\min}$ from 3 to 4.
- **Decision Table:**
  - $S=0, P_{\text{err}}=0$: Accept without correction.
  - $S\ne 0, P_{\text{err}}=1$: Correct Hamming bit $S \in \{1..7\}$.
  - $S=0, P_{\text{err}}=1$: Correct overall parity bit (position 8).
  - $S\ne 0, P_{\text{err}}=0$: Reject as `REJECTED_UNCORRECTABLE` (no correction attempted).
- **Exhaustive Proof (4,096 combinations):** 16/16 clean accepted, 128/128 single-bit corrected, 448/448 double-bit rejected uncorrectable (0 miscorrections), 896/896 weight-3 miscorrected, 224/1120 weight-4 undetected codewords.
