# Communication Channel Models

All channel models operate strictly on encoded frames and return immutable `ChannelResult` objects carrying ground-truth corruption metadata solely for the Evaluation layer.

## 1. Deterministic & Controlled Corruption Models (`core/channel.py`, `simulation/error_generator.py`)

| Channel | Parameters | Semantics |
|---|---|---|
| **Clean** | — | Zero bit flips; frame delivered intact. |
| **Manual** | `positions`, `allow_duplicates=False` | Flips explicit 0-based indices. Strict mode rejects duplicate or out-of-range positions so requested weight is never silently altered. |
| **Single-Bit** | `seed` | Selects 1 uniformly random valid index. |
| **Fixed-Count** | `count` ($k$), `seed` | Samples exact $k$ distinct positions without replacement; rejects impossible $k > n$. |
| **Dense Burst** | `burst_length` ($L$), `start_position`, `seed` | Flips 100% of bits across a contiguous span of length $L$. |
| **Stochastic Burst** | `burst_length` ($L$), `interior_prob=0.5`, `seed` | Flips first and last bits of span; interior bits flipped independently with `interior_prob`. For $L=1$, flips 1 bit; for $L=2$, flips both bits. |
| **Multiple Bursts** | `num_bursts`, `burst_length`, `allow_overlap=False`, `dense=False` | Disjoint partitions by default. When `allow_overlap=True`, computes the **effective** final corruption mask via XOR so canceling double-flips are reported accurately. |
| **Frame Erasure** | `erasure_prob`, optional `bit_channel`, `seed` | Models complete frame loss explicitly (`erased=True, received_bits=None`), never as an empty valid payload. |

## 2. Binary Symmetric Channel (`simulation/binary_symmetric.py`)

- Every bit is flipped independently with probability $p \in [0, 1]$.
- Exact boundary tests: $p = 0 \implies$ 0 flips; $p = 1 \implies$ all $n$ bits flipped.
- Theoretical distributions provided directly by the class:
  - $P(X = k) = \binom{n}{k} p^k (1-p)^{n-k}$
  - $E[X] = n p$
  - $P(X = 0) = (1-p)^n$

## 3. Gilbert–Elliott Two-State Markov Channel (`simulation/gilbert_elliott.py`)

- **States:** `G` (Good, error probability $p_{\text{good}}$) and `B` (Bad, error probability $p_{\text{bad}}$).
- **Transitions:** $\alpha = P(G \to B)$, $\beta = P(B \to G)$.
- **Stationary Distribution (when $\alpha + \beta > 0$):**
  $$\pi_B = \frac{\alpha}{\alpha + \beta}, \qquad \pi_G = \frac{\beta}{\alpha + \beta}, \qquad \overline{\text{BER}} = \pi_G p_{\text{good}} + \pi_B p_{\text{bad}}$$
- **Explicit Conventions:**
  - `initial_state`: `'G'` (default), `'B'`, or `'stationary'`.
  - `transition_before_emit=True` (default): Markov transition occurs before emitting the bit error for each bit position.
  - `persist_state=True` (default): ending state carries into the next frame until `reset()` is called.
  - Degenerate cases ($\alpha = \beta = 0$, absorbing states) are handled explicitly without division-by-zero errors.
- **Statistical Caution:** Observations under persistent Markov state are temporally correlated; independent Bernoulli Wilson CIs are suppressed automatically (`ci_method = "not_applicable_correlated_or_zero_corrupted"`).

## 4. Randomness Policy

All channels accept isolated `random.Random` instances seeded via SHA-256 deterministic derivation (`derive_stable_seed`). Global `random` state is never required for CRS simulations or experiments.
