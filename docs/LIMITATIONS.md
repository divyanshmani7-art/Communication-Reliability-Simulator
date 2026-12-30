# System Limitations & Engineering Boundaries

## 1. Mathematical & Coding-Theory Limitations
- **Scope:** Implements classical educational and standard error-control codes (VRC, LRC, 2D Parity, RFC 1071 Checksum, CRC, Hamming (7,4), SECDED (8,4)). Out of scope for v1.0: Reed–Solomon, BCH, LDPC, Turbo, Polar, and Convolutional codes.
- **Higher-Weight Errors:** SECDED guarantees single-error correction and double-error detection per 8-bit block, but weight $\ge 3$ errors within a block still cause miscorrection (weight 3) or undetected corruption (weight 4 codewords).
- **CRC Approximations:** Long-burst detection formulas ($1 - 2^{-r}$) hold under uniform random interior bit distributions and are not universal guarantees for adversarial or structured burst patterns.

## 2. Channel-Model Limitations
- Models bit-level discrete channels only (no physical modulation, AWGN baseband waveforms, fading SNR curves, or electromagnetic propagation).
- Gilbert–Elliott uses a discrete 2-state Markov chain; real wireless channels often exhibit multi-state or time-varying fading.

## 3. Protocol Assumptions
- Stop-and-Wait ARQ assumes FIFO link ordering and bounded packet lifetimes; alternating 1-bit sequence numbers cannot disambiguate arbitrary unbounded packet reordering.
- Go-Back-N, Selective Repeat, congestion control, and real TCP/UDP socket transmission are explicitly out of scope.

## 4. Offline Packet-Analysis Limitations
- Ethernet FCS is stripped by standard OS capture drivers (`NOT_PRESENT`).
- Fragmented IP packets and snaplen-truncated captures are marked `INCONCLUSIVE` rather than performing stateful IP fragment reassembly or TCP stream reassembly.
- IPv6 extension-header chains beyond direct TCP/UDP/ICMPv6 Next Headers are marked `UNSUPPORTED`.
- NIC TX checksum offloading can make valid outbound captures appear `INVALID`; checksum mismatch alone never proves physical wire errors or tampering.

## 5. Statistical & Benchmark Limitations
- Observing 0 undetected failures in $N$ trials provides only a one-sided upper confidence bound ($1 - 0.05^{1/N}$), never proof of zero error probability.
- Persistent Gilbert–Elliott runs produce correlated samples; independent Bernoulli confidence intervals are intentionally suppressed for correlated runs.
- Benchmarks measure local CPython execution latency and cannot be extrapolated to C/hardware/ASIC/NIC throughput.

## 6. Deployment Limitations
- Flask's built-in development server is bound to `127.0.0.1` with `debug=False` for single-user local engineering demonstrations only — it is **not** hardened for multi-user or public internet deployment.
